import {useNative, atlas, useResource, ErrorMessage, short} from '@synergy-network/portal-native/dapp-sdk';
import {readSelectedRecord} from './selected-network.js';
import {ATLAS_NETWORK, LATEST_INDEXED_BLOCK, latestIndexedBlock} from './observations.js';

const paths = {
  'latest-block': LATEST_INDEXED_BLOCK,
  transactions: 'txs?page=1&limit=3',
  validators: 'validators?page=1&limit=3',
};

export function DappWidget({widgetKey: key}) {
  const n = useNative();
  const allowed = !n.recoverySuspended && n.permit('atlas', 'readNetwork');
  const selected = Number(n.endpoint.chainId) === 9969;
  const path = Object.hasOwn(paths, key) ? paths[key] : null;
  const resource = useResource(async signal => {
    if (!path || !allowed) return null;
    if (selected) return key === 'latest-block' ? readSelectedRecord(atlas, n.endpoint, '', signal) : null;
    const value = await atlas(path, {signal});
    if (key === 'latest-block') return latestIndexedBlock(value);
    if (!Array.isArray(value?.items) || value.items.length > 3 || value.items.some(row => !row || typeof row !== 'object' || Array.isArray(row))) {
      throw Error('Atlas returned an unsupported record list.');
    }
    return value.items;
  }, JSON.stringify([path, allowed, selected, n.endpoint.nic, n.endpoint.genesisHash, n.endpoint.profileSet]));

  if (!allowed) return <p>Allow Atlas network access in Security.</p>;
  if (selected && key !== 'latest-block') return <p>This Atlas widget is unavailable for Chain 9969.</p>;
  if (!path) return <p>This Atlas widget is unavailable.</p>;
  const data = resource.data;
  if (selected) return resource.error ? <ErrorMessage error={resource.error}/> :
    <p>Atlas index · Chain 9969 · {resource.loading ? 'Loading…' : data ? 'Height ' + data.height : 'No matching block'}</p>;
  let content;
  if (resource.error) content = <ErrorMessage error={resource.error}/>;
  else if (resource.loading) content = <p role="status">Loading Atlas records…</p>;
  else if (key === 'latest-block') {
    content = data ? <>
      <strong>{data.height}</strong>
      <p>{data.indexedAt ? <>Indexed <time dateTime={data.indexedAt}>{data.indexedAt}</time></> : 'Indexing time unavailable.'}</p>
    </> : <p>No indexed block was returned.</p>;
  } else {
    content = data?.length
      ? data.map(row => <p key={row.hash || row.address}>{short(key === 'transactions' ? row.hash : row.address)} · {row.status || 'indexed'}</p>)
      : <p>No indexed records.</p>;
  }
  return <>
    <p className="native-source">Atlas · {ATLAS_NETWORK}</p>
    {content}
  </>;
}
