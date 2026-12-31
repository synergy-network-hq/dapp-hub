import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';

test('native original proof reads preserve scope, cancellation and missing results without retry',async()=>{
 const calls=[];let value=null;let native=true;
 globalThis.__r1transport={native:()=>native,invoke:async(...args)=>{calls.push(args);if(value instanceof Error)throw value;return value;}};
 try{
  let source=await readFile(new URL('../src/native-services.js',import.meta.url),'utf8');
  source=source.replace('import {isTauri,invoke} from "@tauri-apps/api/core";','const isTauri=()=>globalThis.__r1transport.native();const invoke=(...args)=>globalThis.__r1transport.invoke(...args);');
  source=source.replace(/from (['"])(\.\/[^'"]+)\1/g,(_,q,p)=>`from ${q}${new URL(`../src/${p.slice(2)}`,import.meta.url).href}${q}`);
  const {nodeNetworkIdentityProofFile:run}=await import(`data:text/javascript;base64,${Buffer.from(source).toString('base64')}`);
  const target={kind:'remote',host:'prepared-val06.example.invalid',port:22,root:'/opt/synergy'};
  for(const operation of ['r1_identity_proof_result','r1_identity_rebind_result']){
   value=null;assert.equal(await run(target,operation),null);
   assert.deepEqual(calls.at(-1),['portal_nodenetwork_identity_proof',{target,operation}]);
   value={version:1,ok:true,result:null};let before=calls.length;
   await assert.rejects(run(target,operation),/No durable completion exists/);assert.equal(calls.length,before+1);
   value=Error('Original result unavailable; preserve original coordinates');before=calls.length;
   await assert.rejects(run(target,operation),/preserve original coordinates/);assert.equal(calls.length,before+1);
   const original=Buffer.from('PUBLIC-SYNTHETIC-ORIGINAL-ONLY').toString('base64');
   value={version:1,ok:true,result:original};assert.equal(await run(target,operation),original);
   assert.deepEqual(calls.at(-1),['portal_nodenetwork_identity_proof',{target,operation}]);
   // A complete public receipt may exceed the historical one-megabyte JSON cap.
   value={version:1,ok:true,result:'A'.repeat(1398104)};assert.equal((await run(target,operation)).length,1398104);
   value={version:1,ok:true,result:'A'.repeat(1398105)};await assert.rejects(run(target,operation),/not confirmed/);
  }
  const before=calls.length;
  for(const operation of ['r1_root_approval_use','identity_generate','REGISTER'])await assert.rejects(run(target,operation),/native validator identity/);
  assert.equal(calls.length,before);
  native=false;await assert.rejects(run(target,'r1_identity_proof_result'),/native validator identity/);
  assert.equal(calls.length,before);
 }finally{delete globalThis.__r1transport;}
});
