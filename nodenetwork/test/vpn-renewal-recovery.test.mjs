import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {vpnRenewalRecoveryView} from '../src/vpn-renewal-recovery.js';
const cancellation=()=>({format:'nodenetwork-vpn-renewal-unused-cancellation-v1',binding:{target_sha256:'a'.repeat(64),manifest_sha256:'b'.repeat(64),formation_sha256:'c'.repeat(64),network_id:'synergy-posy-canary-20261117',chain_id:99999},provider_sha256:'d'.repeat(64),account_id:'account-1',reauthorization_sha256:'e'.repeat(64),request_sha256:'f'.repeat(64),original_enrollment_sha256:'1'.repeat(64),original_server_binding_sha256:'2'.repeat(64),wireguard_public_key:Buffer.alloc(32,7).toString('base64'),setup_key_id:'original-unused-key',name:'nn-'+'3'.repeat(60),intent_sha256:'4'.repeat(64),unused_verified:true,setup_key_absent:true,peer_absence_verified:true});
const observation=()=>({...cancellation(),schema:'nodenetwork-vpn-renewal-unused-observation-v1',setup_key_present:true,setup_key_absent:false,cancellation_pending:false,cancellation_verified:false,mutation_performed:false});
test('closed inspection and cancellation project only public outcome fields',()=>{
 const report=observation(),view=vpnRenewalRecoveryView(report,'renew_inspect');assert.equal(view.setup_key_present,true);assert.equal(view.mutation_performed,false);assert.equal(Object.keys(view).length,9);assert.equal(view.cancellation_verified,false);
 const result=vpnRenewalRecoveryView(cancellation(),'renew_cancel_unused');assert.equal(result.setup_key_absent,true);assert.equal(Object.keys(result).length,5);for(const hidden of ['binding','wireguard_public_key','account_id','name','format'])assert.equal(Object.hasOwn(result,hidden),false);
 for(const pending of [false,true]){const r={...observation(),setup_key_present:false,setup_key_absent:true,unused_verified:pending,cancellation_pending:pending,cancellation_verified:pending};assert.equal(vpnRenewalRecoveryView(r,'renew_inspect').cancellation_verified,pending);}
 assert.equal(vpnRenewalRecoveryView({...observation(),cancellation_pending:true},'renew_inspect').cancellation_pending,true);
});
test('unknown, malformed, unsafe and inconsistent renewal results are refused',()=>{
 for(const operation of ['renew_inspect','renew_cancel_unused']){
  const original=operation==='renew_inspect'?observation():cancellation();
  for(const key of Object.keys(original)){const changed=structuredClone(original);delete changed[key];assert.throws(()=>vpnRenewalRecoveryView(changed,operation));}
  for(const [key,value]of [['secret','never-render'],['provider_sha256','wrong'],['reauthorization_sha256','wrong'],['setup_key_id','<script>'],['wireguard_public_key','bad'],['peer_absence_verified',false],['unused_verified','true']])assert.throws(()=>vpnRenewalRecoveryView({...original,[key]:value},operation));
  assert.throws(()=>vpnRenewalRecoveryView(JSON.stringify(original).replace('"format":','"format":"duplicate","format":'),operation));
  assert.throws(()=>vpnRenewalRecoveryView(Object.assign(Object.create({injected:true}),original),operation));
  assert.throws(()=>vpnRenewalRecoveryView({...original,binding:{...original.binding,unexpected:true}},operation));
  assert.throws(()=>vpnRenewalRecoveryView(JSON.parse(JSON.stringify(original).replace('{','{"__proto__":{},')),operation));
  const accessor={...original};Object.defineProperty(accessor,'name',{get(){throw Error('getter must not run');},enumerable:true});assert.throws(()=>vpnRenewalRecoveryView(accessor,operation),/Unsupported exact/);
 }
 for(const delta of [{mutation_performed:true},{setup_key_absent:true},{setup_key_present:false},{unused_verified:false},{cancellation_verified:true}])assert.throws(()=>vpnRenewalRecoveryView({...observation(),...delta},'renew_inspect'));
 assert.throws(()=>vpnRenewalRecoveryView({...cancellation(),setup_key_absent:false},'renew_cancel_unused'));assert.throws(()=>vpnRenewalRecoveryView({...cancellation(),unused_verified:false},'renew_cancel_unused'));assert.throws(()=>vpnRenewalRecoveryView(observation(),'renew'));
});
test('native IPC successful envelopes reach exact renderer decoder with no status fallback or replay',async()=>{
 const calls=[];let result=observation();globalThis.__nnRenewalView={invoke:async(...args)=>{calls.push(args);return {version:1,ok:true,result};}};
 try{
  let source=await readFile(new URL('../src/native-services.js',import.meta.url),'utf8');source=source.replace('import {isTauri,invoke} from "@tauri-apps/api/core";','const isTauri=()=>true;const invoke=(...args)=>globalThis.__nnRenewalView.invoke(...args);').replace(/from (['"])(\.\/[^'"]+)\1/g,(_,q,p)=>`from ${q}${new URL(`../src/${p.slice(2)}`,import.meta.url).href}${q}`);
  const {nodeNetworkVpn}=await import(`data:text/javascript;base64,${Buffer.from(source).toString('base64')}`);const target={kind:'remote',host:'example',port:22,root:'/opt/synergy'};
  for(const operation of ['renew_inspect','renew_cancel_unused']){result=operation==='renew_inspect'?observation():cancellation();assert.equal(vpnRenewalRecoveryView(await nodeNetworkVpn(target,operation),operation).setup_key_id,'original-unused-key');}
  result={...observation(),setup_key:'forbidden'};const malformed=await nodeNetworkVpn(target,'renew_inspect');assert.throws(()=>vpnRenewalRecoveryView(malformed,'renew_inspect'));assert.equal(calls.length,3);
  assert.deepEqual(calls.map(v=>v[1].operation),['renew_inspect','renew_cancel_unused','renew_inspect']);
  const component=await readFile(new URL('../src/NodeController.jsx',import.meta.url),'utf8');assert.match(component,/operation==='renew_inspect'\|\|operation==='renew_cancel_unused'\)\{const response=vpnRenewalRecoveryView\(value,operation\)/);assert.match(component,/vpn_renew_cancel_unused:'Unused VPN refresh key cancellation verified'/);
 }finally{delete globalThis.__nnRenewalView;}
});
