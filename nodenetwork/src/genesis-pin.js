export function genesisDigest(value) {
 return typeof value === 'string' && [64,96].includes(value.length) && /^[a-f0-9]+$/i.test(value)
  ? value.toLowerCase() : null;
}

export function confirmReportedGenesis(value, expected) {
 const reported = genesisDigest(value);
 if (!reported) throw Error('The selected RPC returned an unsupported Genesis hash.');
 if (reported !== expected) throw Error('The selected RPC Genesis hash does not match the configured pin.');
 return reported;
}

export async function readTestnetIdentity(request,profile,signal) {
 signal?.throwIfAborted();
 const result=await request('synergy_getNetworkVersion',{},{endpoint:profile.rpc,signal});
 signal?.throwIfAborted();
 if (result?.chain_id!=='9969'||result.network?.chain_id!=='9969'||
     !/^[a-f0-9]{96}$/.test(profile.genesisHash)||!/^[a-f0-9]{128}$/.test(profile.nic)||
     result.network.genesis_digest!=='0x'+profile.genesisHash||result.network.NIC!=='0x'+profile.nic)
  throw Error('The Core RPC does not match the selected Testnet Genesis and incarnation.');
 return {chainId:9969,network:profile.networkId,genesis:profile.genesisHash,incarnation:profile.nic};
}
