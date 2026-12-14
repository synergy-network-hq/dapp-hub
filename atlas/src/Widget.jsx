import {readSelectedRecord} from './selected-network.js';
import {JarvisHelp} from "../../jarvis/offline/Help.jsx";
import {snapshotSummary} from "../../jarvis/offline/context.js";
import {useNative,atlas,snrg,useResource,ErrorMessage,short} from "@synergy-network/portal-native/dapp-sdk";
export function DappWidget({widgetKey:key}){
 const n=useNative(),account=n.account.data,proposals=n.governance.data?.proposals||[],address=n.wallet.connection?.address;let body=null;
 const permitted = n.permit('atlas','readNetwork');
 const indexed = Number(n.endpoint.chainId) === 1266;
 const selected = Number(n.endpoint.chainId) === 9969;
 const path = key === 'transactions' ? 'txs?page=1&limit=3' : key === 'validators' ? 'validators?page=1&limit=3' : null;
 const scope = JSON.stringify([key, n.endpointId, n.endpoint.rpc, n.endpoint.chainId, permitted]);
 const resource = useResource(signal => {
   if (!permitted) return null;
   if (indexed && path) return atlas(path, {signal});
   if (selected && key === 'latest-block') return readSelectedRecord(atlas, n.endpoint, '', signal);
   return null;
 }, scope);
 if (!permitted) body=<p>Allow Atlas network access in Security.</p>;
 else if (!indexed) {
   if (selected && key === 'latest-block') body=resource.error ? <ErrorMessage error={resource.error}/> : <p>Indexed height · {resource.loading ? 'Loading…' : resource.data?.height ?? 'Unavailable'}</p>;
   else body=<p>Atlas index unavailable for this network.</p>;
 }
  else if(key==='latest-block')body=<><strong>{n.snapshot.data?.latestBlock||'Loading…'}</strong><p>Chain {n.endpoint.chainId} · {n.snapshot.data?.indexedAt||'Checking index'}</p><ErrorMessage error={n.snapshot.error}/></>;
  else if(resource.error)body=<ErrorMessage error={resource.error}/>;
  else if(resource.loading)body=<p>Loading Atlas records…</p>;
  else body=<>{(resource.data?.items||[]).map(row=><p key={row.hash||row.address}>{key==='transactions'?short(row.hash):short(row.address)} · {key==='transactions'?(row.status||'indexed'):(row.status||'indexed')}</p>)}{!resource.data?.items?.length&&<p>No indexed records.</p>}</>;

 const summary = indexed ? snapshotSummary('Atlas', permitted, n.endpoint.chainId, n.snapshot) : 'The Atlas network index is unavailable for this network.';
 return <>{body}<JarvisHelp app="atlas" key={scope} summary={summary}/></>;
}
