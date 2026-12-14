import test from 'node:test';
import assert from 'node:assert/strict';
import {controllerOperation,readNodeNetwork,serviceProgress,localValidatorReceipt,validatorDraft,installParameters,releaseParameters,R5_BASELINE} from '../nodenetwork/src/nodeNetwork.js';

test('a 9969 validator review starts without a previous network release, digest or incarnation',()=>{
 const draft=validatorDraft({chainId:9969});
 assert.deepEqual(draft,{node_name:'',chain_id:'9969',release_id:'',network_id:'',manifest_sha256:''});
 assert.throws(()=>installParameters(draft,9969));
 const selected={...draft,release_id:'release-test',manifest_sha256:'e'.repeat(64),network_id:'incarnation-test',node_name:'validator-a'};
 assert.equal(installParameters(selected,9969).chain_id,9969);
 for (const stale of [1266,99999,'9.969e3','0x26f1']) assert.throws(()=>installParameters({...selected,chain_id:stale},9969));
});
test('upgrade review depends only on the explicitly selected release and pin',()=>{
 assert.deepEqual(releaseParameters(R5_BASELINE),R5_BASELINE);
 assert.throws(()=>releaseParameters({...R5_BASELINE,manifest_sha256:''}));
});

test('local installation evidence distinguishes matching scope from wrong role, chain and incomplete receipts',()=>{
 const profile={chainId:9969};
 const receipt={installed:true,chainId:9969,role:'validator',packageSha256:'a'.repeat(64),networkId:'incarnation-test'};
 assert.match(localValidatorReceipt(receipt,profile),/still require verification/);
 assert.match(localValidatorReceipt({...receipt,role:'sentry'},profile),/another chain or role/);
 assert.match(localValidatorReceipt({...receipt,chainId:1266},profile),/another chain or role/);
 assert.match(localValidatorReceipt({...receipt,packageSha256:null},profile),/missing/);
 assert.equal(localValidatorReceipt({installed:false},profile),null);
});

test('service registration and custody results preserve explicit false without granting membership',()=>{
 assert.deepEqual(serviceProgress('register',{registered:['/etc/systemd/system/synergy-node.service'],services_started:false,boot_enabled:false}),
   {'Registered service units':1,'Services started':'No','Boot enabled':'No'});
 assert.deepEqual(serviceProgress('commission',{commissioned:true,consensus_started:false}),
   {'Custody commissioned':'Yes','Consensus process started':'No','Production approval reported':'Unreported'});
 assert.equal(serviceProgress('register',{services_started:'true'})['Services started'],'Unreported');
});
test('service snapshots separate health, readiness and state, and omit unrelated payloads',()=>{
 const row={id:'network',state:'running',health:'degraded',readiness:'pending',private_fixture:'hidden'};
 assert.deepEqual(serviceProgress('health',{schema_version:1,services:[row]}),
   {'Observed services':[{service:'network',state:'running',health:'degraded',readiness:'pending'}]});
 assert.deepEqual(serviceProgress('health',{schema_version:2,services:[row]}),{'Service health':'Unreported'});
 assert.deepEqual(serviceProgress('health',{schema_version:1,services:[]}),{'Service health':'No service observations returned'});
 assert.equal(serviceProgress('reinstatement',{}),null);
});

test('current R1 source keeps local permissions separate and legacy RPC cannot infer 9969 telemetry',async()=>{
 const result=serviceProgress('commission',{commissioned:true,profile:'current_r1',consensus_started:false,
   native_runtime_permissions_verified:true,private_custody_copied:false,production_approved:false});
 assert.equal(result['Native runtime permissions verified'],'Yes');
 assert.equal(result['Consensus process started'],'No');
 assert.equal(result['Private custody copied'],'No');
 let calls=0;
 await assert.rejects(readNodeNetwork(()=>{calls++},{chainId:9969,rpc:'https://fixture.invalid'}),/managed R1 native read/);
 assert.equal(calls,0);
});

test('R1 validator setup starts only an installed validator with target approval',()=>{
 for (const operation of ['start','restart']) {
  const target={installed:true,installed_role:'validator',operations:[{operation,available:true}]};
  for (const chainId of [9969,469]) {
   const setup={validatorSetupChainId:chainId};
   assert.equal(controllerOperation(target,operation,setup).available,true);
   for (const role of ['sentry','rpc_gateway','seed','indexer',null]) {
    const other={...target,installed_role:role};
    assert.equal(controllerOperation(other,operation,setup).available,false);
    assert.equal(controllerOperation(other,operation).available,true);
    assert.equal(controllerOperation(other,operation,{validatorSetupChainId:1266}).available,true);
   }
   assert.equal(controllerOperation({...target,installed:false},operation,setup).available,false);
   assert.equal(controllerOperation({...target,operations:[{operation,available:false,blocker:'Target refused'}]},operation,setup).blocker,'Target refused');
  }
 }
});
