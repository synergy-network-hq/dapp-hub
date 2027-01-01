import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {readSelectedRecord} from './selected-network.js';
const owner=JSON.parse(readFileSync(new URL('../test/core-r1-index.json',import.meta.url)));
const id=owner.receipt.data.items[0].transaction_id;
function read(query, document, expectedPath, chainId=9969){
 const signal=new AbortController().signal;
 return readSelectedRecord(async(path, options)=>{
   assert.equal(path,expectedPath);assert.equal(options.signal,signal);return document;
 },{chainId,nic:owner.receipt.data.selected.incarnation_hex,genesisHash:owner.receipt.data.selected.genesis_hex,
    profileSet:owner.receipt.data.selected.activated_profiles_hex},query,signal);
}
test('owner R1 index vectors preserve exact receipt cost, identity and verification limit',async()=>{
 const row=await read(id,owner.receipt,'txs/'+id);
 assert.equal(row.transactionId,id);
 assert.equal(row.height,'7');
 assert.equal(row.feePaidNwei,'340282366920938463463374607431768211455');
 assert.equal(row.protocolFinality,'Unverified');
});
test('indexed head and exact block use the source-backed HTTP routes',async()=>{
 assert.equal((await read('',owner.block,'blocks?page=1&limit=1')).height,'7');
 assert.equal((await read('7',owner.block,'blocks/7')).blockCommitment,owner.block.data.coverage.block_commitment_hex);
 await assert.rejects(read('7',owner.receipt,'blocks/7'),/block projection/);
});
test('rejects wrong network, mismatched coordinates, records, original evidence and claims of finality',async()=>{
 await assert.rejects(read(id,owner.receipt,'unused',1266));
 for(const change of [r=>r.data.selected.chain_id='1266',r=>r.network.genesis_commitment.value='0'.repeat(96),
   r=>r.data.items[0].transaction_id=id.toLowerCase(),r=>r.data.items[0].fee_paid_nwei=1,
   r=>r.data.finality_verified_by_reader=true,r=>r.data.items[0].block_commitment_hex='0'.repeat(96),
   r=>r.data.items[0].original_finality_evidence='',r=>r.data.items[0].original_receipts_evidence='bad!']){
    const response=structuredClone(owner.receipt);change(response);
    await assert.rejects(read(id,response,'txs/'+id));
 }
});
test('empty indexed result is distinct from legacy payloads and unsupported identifiers',async()=>{
 const empty=structuredClone(owner.receipt);empty.data.items=[];
 assert.equal(await read(id,empty,'txs/'+id),null);
 await assert.rejects(read(id,{items:[]},'txs/'+id));
 await assert.rejects(read(id+'\n',owner.receipt,'unused'));
});

test('rejects an internally consistent index from a different 9969 origin',async()=>{
 const selected=owner.receipt.data.selected;
 const endpoint={chainId:9969,nic:selected.incarnation_hex,genesisHash:selected.genesis_hex,profileSet:selected.activated_profiles_hex};
 for(const key of ['nic','genesisHash','profileSet']) {
   await assert.rejects(readSelectedRecord(async()=>owner.receipt,{...endpoint,[key]:'0'.repeat(endpoint[key].length)},id),/no matching/);
 }
});
