import React,{useEffect,useRef,useState} from 'react';
import {Card,Detail,ErrorMessage} from '@synergy-network/portal-native/dapp-sdk';
import {governedActivation} from './governed-activation.js';

export default function GovernedActivationFee({target,permitted,execution,family="ethereum"}) {
 const [text,setText]=useState(''),[quote,setQuote]=useState(null),[prepared,setPrepared]=useState(null),[observation,setObservation]=useState(null),[nonce,setNonce]=useState(''),[pending,setPending]=useState(''),[error,setError]=useState('');
 const generation=useRef(0),mounted=useRef(true),lock=useRef(false);
 useEffect(()=>{mounted.current=true;return()=>{mounted.current=false;generation.current++;};},[]);
 useEffect(()=>{generation.current++;setQuote(null);setPrepared(null);setObservation(null);setError('');},[JSON.stringify(target),permitted,family]);
 useEffect(()=>{if(execution){setText(JSON.stringify(execution,null,2));setQuote(null);}},[execution]);
 async function run(operation) {
  if(lock.current||!permitted||!target)return;lock.current=true;
  const selected=generation.current;setPending(operation);setError('');
  try {
   let parameters;
   if(operation==='fee_quote')parameters={execution_json:text};
   else if(operation==='fee_prepare')parameters={quote_sha256:quote.quote_sha256};
   else {
    if(!/^(0|[1-9][0-9]*)$/.test(nonce)||!Number.isSafeInteger(Number(nonce)))throw Error('Enter the original safe integer intent nonce.');
    parameters={nonce:Number(nonce)};
   }
   const result=await governedActivation(target,family==='membership'?`membership_${operation}`:operation,parameters);
   if(result===null||!mounted.current||selected!==generation.current)return;
   if(operation==='fee_quote'){setQuote(result);setNonce(String(result.nonce));setPrepared(null);setObservation(null);}
   else if(operation==='fee_prepare'){setPrepared(result);setQuote(null);setNonce(String(result.nonce));}
   else{setPrepared(result.prepared);setObservation(result);setQuote(null);}
  }catch(e){if(mounted.current&&selected===generation.current){setError(e.message||String(e));if(operation==='fee_prepare')setQuote(null);}}
  finally{lock.current=false;if(mounted.current)setPending('');}
 }
 const disabled=!permitted||!!pending;
 const final=observation?.finalized_observation;
 return <Card title="Separate fee-account authorization">
  <p>Use the existing funded ordinary treasury on its formation coordinator. Core independently verifies the exact frozen governance approvals before its sealed ML-DSA-87 account key can sign. The validator approvals alone cannot pay a fee or submit an amendment.</p>
  <label>Public verified governance execution<textarea rows={4} maxLength={262144} value={text} disabled={disabled} onChange={e=>{generation.current++;setText(e.target.value);setQuote(null);setPrepared(null);setObservation(null);}}/></label>
  <button type="button" disabled={disabled||!text} onClick={()=>run('fee_quote')}>Read authenticated fee quote</button>
  {quote&&<><Detail data={quote}/><button type="button" disabled={disabled} onClick={()=>run('fee_prepare')}>Review account signing and encryption</button></>}
  <label>Original intent nonce<input value={nonce} inputMode="numeric" disabled={disabled} onChange={e=>{generation.current++;setNonce(e.target.value);setPrepared(null);setObservation(null);setQuote(null);}}/></label>
  <div className="button-row"><button type="button" disabled={disabled||nonce===''} onClick={()=>run('fee_status')}>Reconcile the original intent</button><button type="button" disabled={disabled||prepared?.state!=='prepared'||String(prepared.nonce)!==nonce} onClick={()=>run('submit')}>Review one-use amendment submission</button></div>
  {pending&&<p role="status">Waiting for native {pending}. The original transaction is never automatically resubmitted.</p>}
  {prepared&&<Detail data={prepared}/>}
  {final?<p>Native finalized observation: {final.status} at height {final.block_height}. {family==='membership'?'Verify the exact governed retirement record and certified successor before claiming membership or quorum changed.':'An applied amendment still requires its governed effective height and native history warmup before EVM admission activates.'}</p>:prepared&&<p>{prepared.state==='prepared'?'The exact encrypted intent is prepared; no broadcast has occurred.':observation?.admission_status?.admitted&&observation?.admission_status?.durable?'The original admission is durable; finalization has not yet been observed.':'The original dispatch is pending or uncertain. Reconcile by its immutable transaction ID.'}</p>}
  {observation&&<Detail data={observation}/>}<ErrorMessage error={error}/>
 </Card>;
}
