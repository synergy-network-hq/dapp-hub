import React,{useEffect,useRef,useState} from 'react';
import {invoke,isTauri} from '@tauri-apps/api/core';

export default function WalletRelease({target,permitted}){
 const [input,setInput]=useState(''),[request,setRequest]=useState(''),[result,setResult]=useState(null),[busy,setBusy]=useState(false),[error,setError]=useState('');
 const lock=useRef(false),generation=useRef(0);const scope=JSON.stringify(target);
 useEffect(()=>{generation.current++;setResult(null);setRequest('');setError('');setBusy(false);},[scope]);
 async function run(operation){
  if(lock.current||!permitted||!target)return;lock.current=true;setBusy(true);setError('');const g=generation.current;
  try{
   if(!isTauri())throw Error('Wallet release authoring requires the authenticated native Portal.');
   const parameters=operation==='wallet_release_contract'?{}:operation==='wallet_release_authoring_prepare'?JSON.parse(input):operation==='wallet_release_authoring_sign'?{request_sha256:request,review_sha256:result.review_sha256}:operation==='wallet_release_delegate_issuer'?result.request.parameters:{request_sha256:request};
   const v=await invoke('portal_nodenetwork_wallet_release',{target,operation,parameters});
   if(g!==generation.current||v===null)return;setResult(v);if(v.request_sha256&&operation==='wallet_release_authoring_prepare')setRequest(v.request_sha256);
  }catch(e){if(g===generation.current)setError(e.message||String(e));}finally{lock.current=false;if(g===generation.current)setBusy(false);}
 }
 return <section aria-label="Original owner Wallet release">
  <h3>Publish Wallet dispatch release</h3>
  <p>Select the original formation owner. Review the exact public policy, authenticated predecessor and managed artifact index. A separate sealed issuer signs this release; the original owner delegates only that release. Certified epoch adoption remains a separate required observation.</p>
  <button disabled={!permitted||busy} onClick={()=>run('wallet_release_contract')}>Read compiled Wallet contract</button>
  <label>Reviewed public release parameters<input type="file" accept=".json,application/json" disabled={!permitted||busy} onChange={async e=>{const f=e.target.files?.[0];if(!f)return;if(f.size>131072){setError('The public release input exceeds 128 KiB.');return;}try{const raw=await f.text();JSON.parse(raw);setInput(raw);setResult(null);}catch{setError('Choose a public JSON release parameters file.');}}}/></label>
  <label>Exact public authoring parameters<textarea value={input} maxLength={131072} rows={5} disabled={!permitted||busy} onChange={e=>{setInput(e.target.value);setResult(null);}}/></label>
  <button disabled={!permitted||busy||!input} onClick={()=>run('wallet_release_authoring_prepare')}>Review and prepare scoped issuer</button>
  <label>Original authoring request SHA-256<input value={request} maxLength={64} disabled={!permitted||busy} onChange={e=>{setRequest(e.target.value);setResult(null);}}/></label>
  <button disabled={!permitted||busy||!/^[a-f0-9]{64}$/.test(request)} onClick={()=>run('wallet_release_authoring_status')}>Read original authoring state</button>
  {result?.state==='prepared'&&<button disabled={!permitted||busy} onClick={()=>run('wallet_release_authoring_sign')}>Review exact release signature</button>}
  {request&&<button disabled={!permitted||busy} onClick={()=>run('wallet_release_issuer_preflight')}>Read original owner delegation review</button>}
  {result?.schema==='nodenetwork-wallet-release-delegation-review-v1'&&result.inspection?.state==='ready'&&<button disabled={!permitted||busy} onClick={()=>run('wallet_release_delegate_issuer')}>Review exact origin delegation</button>}
  {result&&<label>Native public release evidence<textarea readOnly rows={10} value={JSON.stringify(result,null,2)}/></label>}
  {error&&<p role="alert">{error}</p>}
 </section>;
}
