// Format only the fields needed for the answer. Never include raw provider errors,
// form contents, controller configuration or arbitrary record objects.
function count(value) {
  if (typeof value === 'number' && !Number.isSafeInteger(value)) return 'unknown';
  if (!['string', 'number', 'bigint'].includes(typeof value)) return 'unknown';
  return /^\d{1,78}$/.test(String(value)) ? String(value) : 'unknown';
}

function label(value) {
  return typeof value === 'string' && /^[a-z0-9 _-]{1,48}$/i.test(value) ? value : 'unknown';
}

function timestamp(value) {
  if (typeof value !== 'number' && typeof value !== 'string') return 'unknown';
  const date = new Date(value);
  return Number.isFinite(date.getTime()) ? date.toISOString() : 'unknown';
}

function available(resource) {
  return resource && !resource.loading && !resource.error && resource.data;
}

function networkPermission(app) {
  return 'Check ' + app + ' network access in Security & permissions to use the displayed observation.';
}

export function snapshotSummary(app, permitted, chainId, snapshot) {
  if (!permitted) return networkPermission(app);
  const data = available(snapshot);
  if (!data) return 'The network snapshot is unavailable. Refresh the page and check the selected network.';
  return [
    'Displayed snapshot for chain ' + count(chainId) + '. Indexed at ' + timestamp(data.indexedAt) + '.',
    'Height ' + count(data.latestBlock) + ', indexed transactions ' + count(data.totalTransactions) + ', peers ' + count(data.peerCount) + '.',
    'Validators active ' + count(data.activeValidators) + ', total ' + count(data.totalValidators) + '.',
  ].join('\n');
}

export function atlasSummary(permitted, chainId, snapshot, detail) {
  if (!permitted) return networkPermission('Atlas');
  if (Number(chainId) !== 1266) return 'The bundled Atlas index requires chain 1266. Check the selected network.';
  const lines = [snapshotSummary('Atlas', true, chainId, snapshot)];
  if (!detail) return lines.concat('Select a record in Atlas for details.').join('\n');
  const record = detail.data;
  if (detail.type === 'transaction') {
    const tx = record?.transaction ?? record?.tx ?? record;
    lines.push('Selected transaction. Indexed status ' + label(tx?.status) + ', block ' + count(tx?.block_number ?? tx?.blockNumber) + '.');
    lines.push('Requested native amount ' + count(tx?.amount_nwei) + ' nwei. Check execution and token events in the receipt before inferring delivery.');
  } else if (detail.type === 'block') {
    const block = record?.block ?? record;
    lines.push('Selected block ' + count(block?.number ?? detail.key) + ', transactions ' + count(block?.txCount) + '. Compare its hash with the canonical block at this height.');
  } else {
    lines.push('Selected ' + label(detail.type) + '. Match its identifier and network before comparing records.');
  }
  return lines.join('\n');
}

export function nodeSummary(permitted, chainId, live) {
  if (!permitted) return networkPermission('NodeNetwork');
  const data = available(live);
  if (!data || data.chain?.chain_id !== Number(chainId)) {
    return 'No matching observation is available. Refresh NodeNetwork and check the selected chain.';
  }
  const ready = data.chain.ready === true ? 'yes' : data.chain.ready === false ? 'no' : 'unknown';
  const lines = [
    'Public RPC observation for chain ' + count(chainId) + ' at ' + timestamp(data.checkedAt) + '.',
    'Ready ' + ready + '. Lifecycle ' + label(data.chain.lifecycle) + '.',
  ];
  for (const [key, name] of [['node', 'RPC node'], ['posy', 'PoSy'], ['sync', 'Sync']]) {
    const result = data.observations?.[key];
    if (data.errors?.[key] || !result || typeof result !== 'object' || Array.isArray(result) || !Object.keys(result).length) {
      lines.push(name + ' observation unavailable.');
      continue;
    }
    const fields = [];
    for (const [field, title] of [['height', 'height'], ['latest_block', 'latest block'], ['peer_count', 'peers'], ['target_height', 'target height']]) {
      if (Object.hasOwn(result, field)) fields.push(title + ' ' + count(result[field]));
    }
    if (typeof result.syncing === 'boolean') fields.push(result.syncing ? 'syncing' : 'syncing flag is false');
    lines.push(name + ' observation received' + (fields.length ? ' (' + fields.join(', ') + ')' : '') + '.');
  }
  lines.push('Use Management to check your own validator. A public RPC observation describes the selected endpoint.');
  return lines.join('\n');
}

export function governanceSummary(permitted, chainId, governance, selectedHash) {
  if (!permitted) return networkPermission('Keystone');
  if (Number(chainId) !== 1266) return 'Select chain 1266 to review bundled Keystone governance.';
  const data = available(governance);
  if (!Array.isArray(data?.proposals)) return 'Refresh proposals to load the indexed governance window.';
  const active = data.proposals.filter(proposal => proposal.state === 'active').length;
  const lines = ['Indexed window covers ' + data.proposals.length + ' proposals, with ' + active + ' marked active.'];
  if (data.complete === false) lines.push('Coverage is partial.');
  const proposal = selectedHash && data.proposals.find(row => row.proposalHash === selectedHash);
  if (proposal) {
    lines.push('Selected proposal status ' + label(proposal.state) + '. Voting opens ' + timestamp(proposal.votingStartsAt) + ' and closes ' + timestamp(proposal.votingEndsAt) + '.');
    lines.push('Refresh proposals and verify quorum and the final execution receipt before relying on the result.');
  }
  return lines.join('\n');
}

export function walletSummary(permitted, chainId, walletChain, tab) {
  if (!permitted) return 'Check Wallet account access in Security & permissions.';
  if (!walletChain) return 'Use Connect Wallet in the Portal header, then review the selected network.';
  if (Number(chainId) !== 1266 || walletChain !== 'synergy:1266') {
    return 'Check the network selection. Bundled transfers require both Wallet and Portal on chain 1266.';
  }
  const guidance = {
    Assets: 'Compare available and staked SNRG separately. Match each token by contract before using a displayed balance.',
    Activity: 'Match the transaction hash, block and execution status in Atlas before retrying.',
    Receive: 'Verify the public receiving address and chain with the sender.',
    Send: 'Compare recipient, amount and fees in the wallet review before signing.',
    'Address book': 'Confirm the full public address independently before saving a contact.',
    Connections: 'Review connected applications and permissions in Portal.',
  };
  return 'Wallet and Portal both select chain 1266. ' + (guidance[tab] ?? 'Review the selected account in Wallet.');
}
