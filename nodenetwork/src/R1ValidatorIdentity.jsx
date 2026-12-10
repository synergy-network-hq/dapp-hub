import {useState} from 'react';
import {Card,Detail} from '@synergy-network/portal-native/dapp-sdk';
import {parseR1ManagedKeyCreationRequest} from '../../shared/data-view/src/r1-managed-key-contract.js';

// Public requests come from the managed workflow. No identity or key is made here.
export function R1ValidatorIdentity({busy,permitted,installed,onRun,onProof}) {
 const [parameters,setParameters]=useState(null),[preview,setPreview]=useState(null);
 const [observation,setObservation]=useState(null),[attempted,setAttempted]=useState(false);
 const [error,setError]=useState(''),[loading,setLoading]=useState(false);
 const [proofResult,setProofResult]=useState(null);
 const disabled=!permitted||busy||loading;
 const scope=preview?.inspection.scope;
 const formationKey=parameters?.role==='formation_authentication'&&scope?.scope_kind==='formation';
 const canCreateFormation=formationKey&&!disabled&&installed&&observation?.stage==='absent'&&!attempted;
 async function select(event){
  const file=event.target.files?.[0];setError('');setParameters(null);setPreview(null);setObservation(null);setAttempted(false);setProofResult(null);
  if(!file)return;
  setLoading(true);
  try{
   if(file.size===0||file.size>16384)throw Error('Choose a public key request smaller than 16 KB.');
   const value=JSON.parse(await file.text());
   const p=parseR1ManagedKeyCreationRequest(value).parameters;
   if(!['node_birth_root','consensus','transport/public','transport/private','transport/service','formation_authentication'].includes(p.role))
    throw Error('Choose a validator identity request.');
   setParameters(p);
  }catch(failure){setError(String(failure?.message||failure));}
  finally{setLoading(false);}
 }
 async function inspect(){
  const record=await onRun('r1_identity_preview',parameters);
  if(record){setPreview(record.response);setObservation(null);}
 }
 async function observe(){
  const record=await onRun('r1_identity_status',{slot_ref:parameters.slot_ref,original_request_sha256:preview.creation_request_sha256});
  if(record)setObservation(record.response);
 }
 async function createFormationKey(){
  if(!canCreateFormation)return;
  setAttempted(true);
  const record=await onRun('r1_identity_generate',parameters);
  if(record)setObservation(record.response);
 }
 const sealed=observation?.stage==='sealed_pending';
 async function proof(operation){
  setError('');setProofResult(null);setLoading(true);
  try{
   // The existing native picker parses the complete plan and preserves u64.
   // Do not decode it or synthesize approval/identity authority in this view.
   const original=await onProof(operation);
   if(original!==null&&original!==undefined){
    if(typeof original!=='string'||!original)throw Error('The original native result was not received. Read the original operation before continuing.');
    setProofResult(operation==='r1_identity_prove'||operation==='r1_identity_proof_result'?'identity proof':'Genesis binding');
   }
  }catch(failure){setError(String(failure?.message||failure));}
  finally{setLoading(false);}
 }
 return <Card title="R1 validator identity">
  <p>Select a managed public key request to inspect its original status or review a Formation authentication key.</p>
  <label>Public key request
   <input type="file" accept="application/json,.json" disabled={disabled} onChange={select}/>
  </label>
  {error&&<p role="alert">{error}</p>}
  {parameters&&<Detail data={{role:parameters.role,algorithm:parameters.algorithm,generation:parameters.key_generation,slot:parameters.slot_ref}}/>}
  <div className="native-actions">
   <button type="button" disabled={disabled||!installed||!parameters} onClick={inspect}>Review identity request</button>
   <button type="button" disabled={disabled||!preview} onClick={observe}>Read original key status</button>
   {formationKey&&<button type="button" disabled={!canCreateFormation} onClick={createFormationKey}>Create Formation authentication key</button>}
  </div>
  {preview&&<Detail data={{chain:preview.inspection.scope.network.chain_id,scope:preview.inspection.scope.scope_kind,originalRequest:preview.creation_request_sha256}}/>}
  <p role="status">{sealed?'Key sealed · admission pending':observation?.stage==='generating_requires_reconciliation'
   ?'Creation needs reconciliation. Preserve this request and read its status.'
   :observation?.stage==='absent'?(formationKey?'No Formation authentication key was reported for this request.':'No managed key was reported for this request.')
   :preview?'Request reviewed. Read its original key status to continue.':'No current key status has been read.'}</p>
  {sealed&&<Detail data={{role:observation.public_key_record.role,generation:observation.key_generation}}/>}
  {sealed&&parameters?.role==='node_birth_root'&&onProof&&<div className="native-actions">
   <button type="button" disabled={disabled||!installed} onClick={()=>proof('r1_identity_prove')}>Review validator proof plan</button>
   <button type="button" disabled={disabled||!installed} onClick={()=>proof('r1_identity_rebind')}>Review Genesis binding plan</button>
   <button type="button" disabled={disabled||!installed} onClick={()=>proof('r1_identity_proof_result')}>Read original identity proof</button>
   <button type="button" disabled={disabled||!installed} onClick={()=>proof('r1_identity_rebind_result')}>Read original Genesis binding</button>
  </div>}
  {proofResult&&<p role="status">Original native {proofResult} result received for the selected plan. Membership and consensus activation remain separate.</p>}
  <p>Private keys stay on the selected host. Key creation alone does not grant membership or start consensus. After an interrupted response, read the original status.</p>
 </Card>;
}
