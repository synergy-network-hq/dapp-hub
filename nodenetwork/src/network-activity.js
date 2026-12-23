// D19 §4.1: this is a public index observation, never a local health or voting signal.
const u64 = text => typeof text === 'string' && /^(0|[1-9][0-9]{0,19})$/.test(text)
  && BigInt(text) < 2n ** 64n;
const digest = value => typeof value === 'string' && /^[0-9a-f]{96}$/.test(value);
export function publicActivity(reply, profile) {
 const {network, data} = reply ?? {};
 const selected = data?.selected;
 if (Number(profile.chainId) !== 9969 || network?.chain_id !== '9969' ||
     !digest(profile.genesisHash) || !/^[0-9a-f]{128}$/.test(profile.nic) ||
     !/^[0-9a-f]{128}$/.test(profile.profileSet) ||
     network.network_incarnation_commitment?.value !== profile.nic ||
     network.genesis_commitment?.value !== profile.genesisHash ||
     network.activated_profiles?.value !== profile.profileSet ||
     selected?.chain_id !== network.chain_id || selected.incarnation_hex !== profile.nic ||
     selected.genesis_hex !== profile.genesisHash || selected.activated_profiles_hex !== profile.profileSet ||
     reply.available !== true || reply.source !== 'atlas_indexer' || data.source !== reply.source ||
     data.verification !== 'STORED_DERIVED_REQUIRES_INDEPENDENT_NATIVE_VERIFICATION' ||
     data.finality_verified_by_reader !== false || !Array.isArray(data.items)) {
  throw Error('Atlas did not return this Testnet’s block records.');
 }
 const {items,coverage} = data;
 if (items.length && (coverage?.complete_height !== items[0].height ||
     coverage?.block_commitment_hex !== items[0].block_commitment_hex)) throw Error('Atlas block range changed.');
 return items.map((item,i) => {
  if (!u64(item.height) || !u64(item.epoch) || !digest(item.block_commitment_hex) ||
      !digest(item.parent_commitment_hex) || !Number.isSafeInteger(item.transaction_count) ||
      item.transaction_count < 0 || (i && (BigInt(items[i-1].height) !== BigInt(item.height)+1n ||
      items[i-1].parent_commitment_hex !== item.block_commitment_hex))) throw Error('Atlas block sequence is incomplete.');
  const time = typeof item.observed_at === 'string' && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)$/.test(item.observed_at)
   ? Date.parse(item.observed_at) : NaN;
  return {height:item.height, epoch:item.epoch, id:item.block_commitment_hex, parent:item.parent_commitment_hex,
   transactions:item.transaction_count, indexed:Number.isFinite(time) && time>0 ? time : null};
 }).reverse();
}

// A new page may overlap or be far ahead. Never interpolate across missing records.
export function appendActivity(previous, incoming) {
 if (!incoming.length) return previous;
 const first=BigInt(incoming[0].height);
 const head=previous.filter(r=>BigInt(r.height)<first);
 const last=head.at(-1);
 if (last && BigInt(last.height)+1n===first && last.id!==incoming[0].parent) return incoming;
 return [...head,...incoming].slice(-60);
}
export function indexIntervals(rows) {
 return rows.map((r,i)=>{
  const prev=rows[i-1];
  return prev && prev.indexed!==null && r.indexed!==null && r.indexed>=prev.indexed &&
    BigInt(r.height)===BigInt(prev.height)+1n && r.parent===prev.id ? (r.indexed-prev.indexed)/1000 : null;
 });
}
export const formatCount = n => n == null ? 'Unavailable' : BigInt(n).toLocaleString('en-US');
