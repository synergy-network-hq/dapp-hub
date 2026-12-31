import React,{useEffect,useRef,useState} from 'react';
import {Detail,ErrorMessage} from '@synergy-network/portal-native/dapp-sdk';
import {governedActivation} from './governed-activation.js';
import GovernedActivationFee from './GovernedActivationFee.jsx';

export default function GovernedMembership({target,permitted}){
 const [retired,setRetired]=useState(''),[draft,setDraft]=useState(''),[review,setReview]=useState(null),[vote,setVote]=useState(null),[votes,setVotes]=useState(''),[execution,setExecution]=useState(null),[pending,setPending]=useState(''),[error,setError]=useState('');
 const generation=useRef(0),mounted=useRef(true),lock=useRef(false);
 useEffect(()=>{mounted.current=true;return()=>{mounted.current=false;generation.current++;};},[]);
 useEffect(()=>{generation.current++;setReview(null);setVote(null);setExecution(null);setError('');},[JSON.stringify(target),permitted]);
 async function run(operation){
  if(lock.current||!permitted||!target)return;lock.current=true;const selected=generation.current;setPending(operation);setError('');
  try{
   const parameters=operation==='prepare_review'?{retired_validator_id:retired}:['review','approval_status'].includes(operation)?{draft_json:draft}:operation==='assemble'?{review_root:review.review_root,votes_json:votes}:{review_root:review.review_root};
   const result=await governedActivation(target,`membership_${operation}`,parameters);
   if(result===null||!mounted.current||generation.current!==selected)return;
   if(['prepare_review','review'].includes(operation)){
    if(result.schema!=='synergy-membership-retirement-review-v1'||result.weighted_quorum_required!==true)throw Error('The native owner did not verify the old frozen authority.');
    setReview(result);setDraft(JSON.stringify(result.draft,null,2));setVote(null);setExecution(null);
   }else if(['approve','approval_status'].includes(operation))setVote(result);else setExecution(result);
  }catch(e){if(mounted.current&&generation.current===selected)setError(e.message||String(e));}
  finally{lock.current=false;if(mounted.current&&generation.current===selected)setPending('');}
 }
 const disabled=!permitted||!!pending;
 return <section aria-label="Governed validator membership retirement">
  <h3>Retire an existing validator membership</h3>
  <p>The current frozen committee must approve the exact registry change using both count and weight quorum. Retirement takes effect only through the certified successor epoch. This does not remove a machine or replace its custody or Genesis.</p>
  <label>Existing validator identity to retire<input value={retired} maxLength={128} disabled={disabled} onChange={e=>{setRetired(e.target.value);setReview(null);setVote(null);setExecution(null);}}/></label>
  <button type="button" disabled={disabled||!retired} onClick={()=>run('prepare_review')}>Prepare retirement from the live authority</button>
  <label>Exact public retirement draft<textarea rows={5} maxLength={65536} value={draft} disabled={disabled} onChange={e=>{setDraft(e.target.value);setReview(null);setVote(null);setExecution(null);}}/></label>
  <div className="button-row"><button type="button" disabled={disabled||!draft} onClick={()=>run('review')}>Read native retirement review</button><button type="button" disabled={disabled||!draft} onClick={()=>run('approval_status')}>Read original retirement approval</button></div>
  {review&&<><dl>
   <dt>Original Genesis</dt><dd>{review.draft.spec.genesis_hash}</dd>
   <dt>Retired registry identity</dt><dd>{review.draft.spec.retired_validator_id}</dd>
   <dt>Current committee / count quorum</dt><dd>{review.old_validator_count} / {review.old_count_quorum}</dd>
   <dt>Next committee / count quorum</dt><dd>{review.next_validator_count} / {review.next_count_quorum}</dd>
   <dt>Frozen weight quorum</dt><dd>Required and independently verified by Core</dd>
   <dt>Effective certified epoch</dt><dd>{review.draft.spec.effective_epoch}</dd>
   <dt>Approving validator</dt><dd>{review.validator_id}</dd>
  </dl><Detail data={review.draft.spec}/><button type="button" disabled={disabled} onClick={()=>run('approve')}>Review this validator’s exact retirement approval</button></>}
  {vote&&<label>Public retirement vote<textarea readOnly rows={5} value={JSON.stringify(vote,null,2)}/></label>}
  {review&&<><label>Collected public retirement votes (JSON array)<textarea rows={4} maxLength={131072} value={votes} disabled={disabled} onChange={e=>{setVotes(e.target.value);setExecution(null);}}/></label><button type="button" disabled={disabled||!votes} onClick={()=>run('assemble')}>Verify the current count and weight quorum</button></>}
  {execution&&<Detail data={execution}/>}
  <GovernedActivationFee target={target} permitted={permitted&&!pending} execution={execution?.execution} family="membership"/>
  {pending&&<p role="status">Waiting for the native {pending} operation. Do not repeat an uncertain request.</p>}<ErrorMessage error={error}/>
 </section>;
}
