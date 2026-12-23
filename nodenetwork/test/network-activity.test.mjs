import {test} from 'node:test';
import assert from 'node:assert/strict';
import {publicActivity,appendActivity,indexIntervals,formatCount} from '../src/network-activity.js';

const profile={chainId:9969,nic:'a'.repeat(128),genesisHash:'b'.repeat(96),profileSet:'c'.repeat(128)};
const digest=h=>BigInt(h).toString(16).padStart(96,'0');
const block=h=>({height:String(h),epoch:'1',block_commitment_hex:digest(h),parent_commitment_hex:digest(h-1),
  transaction_count:0,observed_at:'2026-12-23T05:00:'+String(h*2).padStart(2,'0')+'Z'});
function page(...heights){
 const items=heights.map(block);
 return {available:true,source:'atlas_indexer',network:{chain_id:'9969',genesis_commitment:{value:profile.genesisHash},
  network_incarnation_commitment:{value:profile.nic},activated_profiles:{value:profile.profileSet}},
  data:{selected:{chain_id:'9969',incarnation_hex:profile.nic,genesis_hex:profile.genesisHash,activated_profiles_hex:profile.profileSet},
   verification:'STORED_DERIVED_REQUIRES_INDEPENDENT_NATIVE_VERIFICATION',finality_verified_by_reader:false,source:'atlas_indexer',
   coverage:{complete_height:items[0]?.height,block_commitment_hex:items[0]?.block_commitment_hex},items}};
}
test('only the selected 9969 block sequence is eligible for the dashboard',()=>{
 const data=page(3,2,1);
 assert.deepEqual(publicActivity(data,profile).map(x=>x.height),['1','2','3']);
 for(const key of ['nic','genesisHash','profileSet','chainId'])assert.throws(()=>publicActivity(data,{...profile,[key]:'0'}));
 assert.throws(()=>publicActivity(page(4,2),profile));
 data.data.items[0].parent_commitment_hex=digest(0);
 assert.throws(()=>publicActivity(data,profile));
 assert.equal(formatCount('18446744073709551615'),'18,446,744,073,709,551,615');
});
test('overlaps are deduplicated, gaps stay blank and an incompatible parent starts fresh',()=>{
 const read=(...h)=>publicActivity(page(...h),profile);
 const initial=read(3,2,1);
 const history=appendActivity(initial,read(4,3));
 assert.deepEqual(indexIntervals(history),[null,2,2,2]);
 assert.deepEqual(indexIntervals(appendActivity(history,read(7,6))),[null,2,2,2,null,2]);
 const next=read(5);next[0].parent=digest(9);
 assert.deepEqual(appendActivity(history,next),next);
});
test('missing or zero dates never supply fabricated samples',()=>{
 const data=page(4,3,2,1);
 data.data.items[1].observed_at=null;
 data.data.items[2].observed_at='1970-01-01T00:00:00Z';
 assert.deepEqual(indexIntervals(publicActivity(data,profile)),[null,null,null,null]);
});
