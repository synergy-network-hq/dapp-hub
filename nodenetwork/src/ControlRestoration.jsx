import {useState} from 'react';
import {Card,ErrorMessage} from '@synergy-network/portal-native/dapp-sdk';
import {restoreNodeNetworkControl,restoreGatewayMetadata} from './native-services.js';
export default function ControlRestoration({target,disabled}){
 const[busy,setBusy]=useState(false),[message,setMessage]=useState(''),[error,setError]=useState('');
 async function restore(metadata=false){
  if(busy||disabled)return;
  setBusy(true);setError('');setMessage('');
  try{
   const reply=await (metadata?restoreGatewayMetadata:restoreNodeNetworkControl)(target);
   if(metadata){
    if(reply===null)return;
    if(reply?.ok!==true||reply?.result?.schema!=='nodenetwork-gateway-metadata-restored-v1'||reply.result.metadata_restored!==true)throw Error('Current Gateway metadata could not be confirmed.');
    setMessage('Current Gateway custody verified and management metadata recorded. The relay and keys remain in place.');return;
   }
   if(reply===null)return;
   if(reply?.version!==1||reply?.ok!==true||reply?.result?.schema!=='nodenetwork-restored-gateway-control-v1'||reply.result.controller_restored!==true||['grants_recreated','runtime_replaced','custody_replaced'].some(k=>reply.result[k]!==false))throw Error('Management restoration could not be confirmed. Inspect the original target before another action.');
   setMessage('Gateway management restored. Inspect the target to continue.');
  }catch(error){setError(String(error?.message??error));}finally{setBusy(false);}
 }
 return <Card title="Missing Gateway management">
  <p>Restore management access for this previously installed Gateway. Native review verifies the original installation, current software, signed network and existing running service. Later changes require their own approval.</p>
  <button type="button" disabled={disabled||busy||target.kind!=='remote'||!!target.guest} onClick={()=>restore(false)}>{busy?'Verifying Gateway…':'Restore missing Gateway management'}</button>
  <button type="button" disabled={disabled||busy||target.kind!=='remote'||!!target.guest} onClick={()=>restore(true)}>Verify existing Gateway and restore current metadata</button>
  {message&&<p role="status">{message}</p>}<ErrorMessage error={error}/>
 </Card>;
}
