import React,{useEffect,useRef,useState} from 'react';
import {governedActivation,activationPolicy} from './governed-activation.js';
import GovernedActivationFee from './GovernedActivationFee.jsx';

export default function GovernedActivation({target,permitted}) {
 const [draft,setDraft]=useState(''),[review,setReview]=useState(null),[approval,setApproval]=useState(null),[votes,setVotes]=useState(''),[assembled,setAssembled]=useState(null),[busy,setBusy]=useState(false),[error,setError]=useState('');
 const [policyInput,setPolicyInput]=useState('');
 const scope=JSON.stringify(target);
 const generation=useRef(0),mounted=useRef(true),lock=useRef(false);
 useEffect(()=>{mounted.current=true;return()=>{mounted.current=false;generation.current++;};},[]);
 useEffect(()=>{generation.current++;setReview(null);setApproval(null);setAssembled(null);setError('');setBusy(false);},[scope,permitted]);
 async function run(operation) {
  if(lock.current||!permitted||!target)return;lock.current=true;
  const selected=generation.current;setBusy(true);setError('');
  try {
   const parameters=operation==='prepare_review'?{policy_json:policyInput}:['review','approval_status'].includes(operation)?{draft_json:draft}:operation==='assemble'?{review_root:review.review_root,votes_json:votes}:{review_root:review.review_root};
   const result=await governedActivation(target,operation,parameters);
   // A target change invalidates display state; native independently binds it.
   if(!mounted.current||generation.current!==selected)return;
   if(result===null)return;
   if(operation==='review'||operation==='prepare_review'){activationPolicy(result);setReview(result);setDraft(JSON.stringify(result.draft,null,2));setApproval(null);setAssembled(null);}
   else if(operation==='approve'||operation==='approval_status')setApproval(result);
   else setAssembled(result);
  }catch(e){if(mounted.current&&generation.current===selected)setError(e.message||String(e));}finally{lock.current=false;if(mounted.current&&generation.current===selected)setBusy(false);}
 }
 let policy=null;try{if(review)policy=activationPolicy(review);}catch{}
 const spec=review?.draft?.spec;
 return <section aria-label="Governed AIVM compatibility activation">
  <h3>Review AIVM compatibility</h3>
  <p>Review a public amendment against this validator’s authenticated Canary and original Genesis. Each validator approves the same proposal. Submission also requires the separate fee-account signature.</p>
  <label>Load the reviewed public policy candidate<input type="file" accept="application/json,.json" disabled={busy||!permitted} onChange={async e=>{
   const f=e.target.files?.[0];if(!f)return;
   if(f.size>8192){setError('The public policy file exceeds 8 KiB.');return;}
   try{const text=await f.text();JSON.parse(text);setPolicyInput(text);setReview(null);setApproval(null);setAssembled(null);setError('');}catch{setError('Choose a public JSON policy candidate.');}
  }}/></label>
  <label>Explicit public policy JSON<textarea value={policyInput} maxLength={8192} rows={4} disabled={busy||!permitted} onChange={e=>{setPolicyInput(e.target.value);setReview(null);setApproval(null);setAssembled(null);}}/></label>
  <button type="button" disabled={busy||!permitted||!target||!policyInput} onClick={()=>run('prepare_review')}>Prepare a draft from the live frozen authority</button>
  <label>Public amendment draft<textarea value={draft} maxLength={65536} rows={5} disabled={busy||!permitted} onChange={e=>{setDraft(e.target.value);setReview(null);setApproval(null);setAssembled(null);}}/></label>
  <button type="button" disabled={busy||!permitted||!target||!draft} onClick={()=>run('review')}>Read native review</button>
  <button type="button" disabled={busy||!permitted||!target||!draft} onClick={()=>run('approval_status')}>Read the original durable approval</button>
  {review&&policy&&<dl>
   <dt>Network / chain</dt><dd>{spec.network_id} / {spec.chain_id}</dd>
   <dt>Original Genesis</dt><dd>{spec.genesis_hash}</dd>
   <dt>Frozen epoch</dt><dd>{spec.frozen_epoch} · {spec.frozen_epoch_context_root}</dd>
   <dt>Policy</dt><dd>{policy.engine} · {policy.fork} · {spec.policy_sha256}</dd>
   <dt>Gas / base fee</dt><dd>{policy.block_gas_limit} / {policy.base_fee_nwei} nWei</dd>
   <dt>Native fee recipient</dt><dd>0x{policy.fee_collector?.map(n=>n.toString(16).padStart(2,'0')).join('')}</dd>
   <dt>Inclusion window</dt><dd>{spec.install_height}–{review.draft.proposal.expires_at_height}</dd>
   <dt>Effective height</dt><dd>{spec.activation_height} · requires 256 native parent blocks</dd>
   <dt>Approving validator</dt><dd>{review.validator_id}</dd>
   <dt>Review commitment</dt><dd>{review.review_root}</dd>
  </dl>}
  {review&&<button type="button" disabled={busy||!permitted} onClick={()=>run('approve')}>Review this validator’s approval</button>}
  {approval&&<label>Public validator approval<textarea readOnly rows={5} value={JSON.stringify(approval,null,2)}/></label>}
  {review&&<><label>Collected public votes (JSON array)<textarea value={votes} maxLength={131072} rows={4} disabled={busy||!permitted} onChange={e=>{setVotes(e.target.value);setAssembled(null);}}/></label><button type="button" disabled={busy||!permitted||!votes} onClick={()=>run('assemble')}>Verify frozen count and weight quorum</button></>}
  {assembled&&<label>Verified public execution<textarea readOnly rows={5} value={JSON.stringify(assembled,null,2)}/></label>}
  <GovernedActivationFee target={target} permitted={permitted&&!busy} execution={assembled?.execution}/>
  {error&&<p role="alert">{error}</p>}
 </section>;
}
