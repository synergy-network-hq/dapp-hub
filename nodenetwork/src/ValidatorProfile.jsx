import {useState} from 'react';
import {openExternal} from '@synergy-network/portal-native/dapp-sdk';
import {validatorIdentityText} from './node-identity-text.js';
import {WorkspaceIcon as Icon} from './WorkspaceUI.jsx';

// Only the public address crosses into Atlas. A local file or a typed address
// identifies a profile but grants no permission to publish a label.
export function ValidatorProfile({address,canRead}) {
 const [text,change]=useState(''),[error,report]=useState('');
 const open=async e=>{
  e.preventDefault();
  try {
   if(!canRead())throw Error('Allow public network access in Portal first.');
   const id=validatorIdentityText(address||text.trim(),{allowHistorical:false});
   await openExternal('https://atlas.synergy-network.io/#/validators/'+encodeURIComponent(id));
   report('');
  }catch(reason){report(reason.message||'Portal couldn’t open Atlas.');}
 };
 return <form className="nn-name" onSubmit={open}>
  <div><Icon name="globe" size={19}/><strong>Public nickname</strong></div>
  <p>Give your validator a name people can recognize in Atlas. You can change it later with the Wallet that registered the validator. Your address stays the same.</p>
  {address?<bdi>{address}</bdi>:<label>Validator address<input value={text} placeholder="synv1…" onChange={e=>{change(e.target.value);report('');}} autoComplete="off" spellCheck={false} required/></label>}
  <button className="nn-link" type="submit">Manage nickname in Atlas <Icon name="external" size={16}/></button>
  {error&&<p role="alert">{error}</p>}
 </form>;
}
