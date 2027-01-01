// Public HTTP projections from 10-Atlas/atlas-v3/backend/src/r1IndexedReads.ts.
// The index reports a release coordinate. These checks do not authenticate
// Genesis, original PoSy certificates or receipt inclusion.
const txId = /^(?:syntxn|synxxn)[A-Za-z0-9_-]{64}$(?![\s\S])/;
const hex = (value, digits) => typeof value === 'string' && value.length === digits && !/[^a-f0-9]/.test(value);
const uint = (value, bits=64) => typeof value === 'string' && value.length <= 39 &&
  /^(0|[1-9][0-9]*)$/.test(value) && BigInt(value) < (1n << BigInt(bits));
const profile = value => typeof value?.name === 'string' && /^[!-~]{1,128}$/.test(value.name) &&
  Number.isInteger(value.revision) && value.revision > 0 && value.revision <= 4294967295;
function originalBytes(value, maxBytes, allowEmpty=false) {
  if (typeof value !== 'string' || (value.length === 0 && !allowEmpty) || value.length % 4 ||
      value.length > 4*Math.ceil(maxBytes/3) || /[^A-Za-z0-9+/=]/.test(value)) return false;
  const padding = value.endsWith('==') ? 2 : value.endsWith('=') ? 1 : 0;
  if (value.indexOf('=') !== (padding ? value.length-padding : -1) || value.length/4*3-padding > maxBytes) return false;
  return padding === 0 || (padding === 1 ? /[AEIMQUYcgkosw048]=$/.test(value) : /[AQgw]==$/.test(value));
}
function digestMatches(value, algorithm, digest) {
  return value?.algorithm === algorithm && value.encoding === 'lowercase-hex' && value.value === digest;
}
function selectedCoordinate(network, selected) {
  if (network?.chain_id !== '9969' || selected?.chain_id !== '9969' ||
      network.presentation_version !== 2 || selected.presentation_version !== 2 ||
      selected.identity_profile !== 'APQE-NATIVE-ID' || selected.identity_revision !== 1 ||
      network.identity_profile?.name !== selected.identity_profile || network.identity_profile.revision !== 1 ||
      !hex(selected.incarnation_hex,128) || !hex(selected.genesis_hex,96) || !hex(selected.activated_profiles_hex,128) ||
      !hex(selected.release_artifact_sha256,64) || !['block','state','receipt'].every(k=>profile(selected.object_profiles?.[k])) ||
      !digestMatches(network.network_incarnation_commitment,'SHA3-512',selected.incarnation_hex)) return false;
  const genesis = network.genesis_commitment, active = network.activated_profiles;
  return selected.genesis_profile === 'SYNERGY-GENESIS-R1' && [3,4,5,7].includes(selected.genesis_revision) &&
    digestMatches(genesis,'SHA3-384',selected.genesis_hex) && genesis.profile?.name === selected.genesis_profile &&
    genesis.profile.revision === selected.genesis_revision && digestMatches(active,'SHA3-512',selected.activated_profiles_hex) &&
    profile(active.profile) && active.profile.name === selected.activated_profile_name && active.profile.revision === selected.activated_profile_revision;
}

export async function readSelectedRecord(atlas, endpoint, query, signal) {
  if (Number(endpoint?.chainId) !== 9969) throw Error('Select Chain 9969.');
  const transaction = txId.test(query);
  if (query !== '' && !transaction && !uint(query)) throw Error('Enter a decimal block height or a full native transaction ID.');
  const path = query === '' ? 'blocks?page=1&limit=1' : transaction ? 'txs/'+query : 'blocks/'+query;
  const reply = await atlas(path, {signal});
  const data = reply?.data, coverage = data?.coverage;
  if (reply?.available !== true || reply.source !== 'atlas_indexer' || data?.source !== 'atlas_indexer' ||
      data.verification !== 'STORED_DERIVED_REQUIRES_INDEPENDENT_NATIVE_VERIFICATION' || data.finality_verified_by_reader !== false ||
      !selectedCoordinate(reply.network,data.selected) || data.selected.incarnation_hex !== endpoint.nic ||
      data.selected.genesis_hex !== endpoint.genesisHash || data.selected.activated_profiles_hex !== endpoint.profileSet ||
      !uint(coverage?.start_height) || !uint(coverage.complete_height) ||
      BigInt(coverage.start_height) > BigInt(coverage.complete_height) || !hex(coverage.block_commitment_hex,96) ||
      !Array.isArray(data.items) || data.items.length > 1) {
    throw Error('Atlas has no matching Chain 9969 R1 index response.');
  }
  const [row] = data.items;
  if (!data.items.length) return null;
  if (!uint(row?.height) || BigInt(row.height) < BigInt(coverage.start_height) || BigInt(row.height) > BigInt(coverage.complete_height) ||
      (row.height === coverage.complete_height && row.block_commitment_hex !== coverage.block_commitment_hex) ||
      ![row.block_commitment_hex,row.state_commitment_hex,row.receipts_commitment_hex].every(value=>hex(value,96)) ||
      !originalBytes(row.original_finality_evidence,4*1024*1024,row.height === '0') ||
      !originalBytes(row.original_receipts_evidence,128*1024*1024) ||
      (query === '' && row.height !== coverage.complete_height) || (!transaction && query !== '' && row.height !== query)) {
    throw Error('Atlas record does not match the requested block or indexed coverage.');
  }
  const summary = {height:row.height, blockCommitment:row.block_commitment_hex,
    releaseDigest:data.selected.release_artifact_sha256, networkIncarnation:data.selected.incarnation_hex, protocolFinality:'Unverified'};
  if (!transaction) {
    if (!hex(row.parent_commitment_hex,96) || !uint(row.epoch) || !Number.isInteger(row.transaction_count) ||
        row.transaction_count < 0 || row.transaction_count > 1021 || typeof row.observed_at !== 'string' ||
        !(row.consensus_timestamp === null || typeof row.consensus_timestamp === 'string')) {
      throw Error('Atlas returned an unsupported block projection.');
    }
    return {...summary, transactionCount:row.transaction_count};
  }
  if (row.transaction_id !== query || !Number.isInteger(row.transaction_index) || row.transaction_index < 0 || row.transaction_index > 1020 ||
      !['applied','reverted','resource_exhausted'].includes(row.status) || !uint(row.gas_used) || !uint(row.fee_paid_nwei,128) ||
      !hex(row.events_commitment_hex,96) || !(row.error_code === null || (row.status !== 'applied' && typeof row.error_code === 'string' && /^[!-~]{1,128}$/.test(row.error_code)))) {
    throw Error('Atlas receipt identity, status or amounts do not match the current read contract.');
  }
  return {...summary,transactionId:query,indexedExecutionStatus:row.status,gasUsed:row.gas_used,feePaidNwei:row.fee_paid_nwei};
}
