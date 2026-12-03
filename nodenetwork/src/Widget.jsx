import {JarvisHelp} from "../../jarvis/offline/Help.jsx";
import {snapshotSummary} from "../../jarvis/offline/context.js";
import {useNative,atlas,snrg,useResource,ErrorMessage,short} from "@synergy-network/portal-native/dapp-sdk";
export function DappWidget({widgetKey:key}){
 const n=useNative(),account=n.account.data,proposals=n.governance.data?.proposals||[],address=n.wallet.connection?.address;let body=null;
 const permitted = n.permit('node','readNetwork');
  const data=n.snapshot.data;
  body=key==='validator-status'?<><strong>{data?.activeValidators??'—'} active validators</strong><p>{data?.totalValidators??'—'} total validator nodes</p></>:<><strong>Chain {n.endpoint.chainId}</strong><p>Latest block {data?.latestBlock||'Unavailable'} · {data?.peerCount??'—'} peers</p></>;
  if(!permitted)body=<p>Allow NodeNetwork access in Security.</p>;
  else if(n.snapshot.error)body=<ErrorMessage error={n.snapshot.error}/>;
 const summary = snapshotSummary('NodeNetwork', permitted, n.endpoint.chainId, n.snapshot);
 const scope = key + ':' + n.endpointId + ':' + n.endpoint.chainId + ':' + permitted;
 return <>{body}<JarvisHelp app="nodenetwork" key={scope} summary={summary}/></>;
}
