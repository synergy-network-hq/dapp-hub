import {Copy} from '@synergy-network/portal-native/dapp-sdk';
import {WorkspaceIcon as Icon} from './WorkspaceUI.jsx';
import './community-registration.css';

const conditions={
 REGISTRATION_UNAVAILABLE:['Registration needs a newer node release','This release can’t prepare validator registrations. Check Updates for a release with registration support. Your computer hasn’t been changed.'],
 OWNER_PROOF_PENDING:['Checking the owner Wallet','The node is checking the public account against finalized network data.'],
 OWNER_WALLET_UNREGISTERED:['Register your Wallet on Testnet','Open Synergy Wallet and finish registering this account on Testnet 9969. Your validator identity is saved. Portal will check again automatically.'],
 OWNER_EVIDENCE_REQUIRED:['Waiting for the account proof','The node will retry the public gateway until it can verify the owner account.'],
 OWNER_APPROVAL_INVALID:['Wallet approval could not be verified','The node will prepare a fresh request. Check the details again in Wallet before approving.'],
 OWNER_APPROVAL_STALE:['The earlier request is out of date','The node will update the request and ask you to review it again. The previous approval cannot be reused.'],
 OWNER_BALANCE_INSUFFICIENT:['Registration fee needs funding','Add tSNRG to the owner Wallet to cover the network fee. The node will recheck your balance automatically. Bonding is separate.'],
 REGISTRATION_EVIDENCE_REQUIRED:['Checking registration details','The node will retry the network and prepare your request when the required evidence is available.'],
 VERIFYING_APPROVAL:['Checking your approval','The validator is verifying the Wallet signature against the request you reviewed.'],
 SUBMITTING:['Submitting your registration','The node will check the original transaction if the gateway’s reply is delayed.'],
 SUBMISSION_UNKNOWN:['Looking up the transaction','The gateway hasn’t confirmed delivery. The node will check the original transaction before trying again.'],
 REGISTRATION_NOT_APPLIED:['Registration wasn’t applied','The finalized receipt shows the registration did not take effect. Review the transaction details in Diagnostics.'],
 FINALIZATION_EVIDENCE_REQUIRED:['Waiting for finalization','The node will check the receipt and validator record against the same finalized network state. You can reopen setup at any time.'],
 SSH_ROLE_UNAVAILABLE:['Connect to the computer','Check its host name, port, SSH account and saved host identity. Then check the connection again.'],
 ROLE_ACCESS_UNAVAILABLE:['Check the validator account','Confirm this account can access its validator directory. Portal will check it again when you retry.'],
 RELEASE_UNAVAILABLE:['Installer unavailable','Open a Portal release with the verified installer for this computer. Your current selection is saved.'],
 INSTALLED_MISMATCH:['Review installed software','The installation differs from the selected release. Inspect it in Updates before continuing.'],
 NATIVE_INSTALLER_UNAVAILABLE:['Choose a compatible computer','This computer needs a native installer for its platform. Choose another supported computer or inspect an existing installation.'],
 RECONCILE_REQUEST:['Setup was interrupted','Continue with your original setup. Portal will check the saved installation and reuse your validator identity.'],
 DELIVERY_UNKNOWN:['Checking delivery','Portal will look up your original request before making another submission.'],
 WALLET_APPROVAL_REQUIRED:['Review in Wallet','Check the validator, owner and any fees before approving this registration.'],
};
const problems={
 wallet:['Couldn’t open Wallet','Open Synergy Network Wallet on this computer. Check the existing review before trying again.'],
 owner:['Reconnect the owner Wallet','This computer has a saved registration for another account. Choose the Wallet used to start it.'],
 read:['Couldn’t confirm setup','Check the computer’s connection. Portal will look for the original request on the next check.'],
 uncertain:['Checking the original request','The computer did not confirm the last change. Portal will check the saved request again.'],
 evidence:['Registration unverified','The response didn’t match the original request or its proof. Check the recorded status before continuing.']
};
function Message({icon='info',title,children,alert=false}){
 return <div className="nn-guidance" role={alert?'alert':'status'}>
  <Icon name={icon}/><div><strong>{title}</strong>{children}</div>
 </div>;
}
function Field({label,value,copy=false}){
 return <div><dt>{label}</dt><dd><span>{value}</span>{copy&&<Copy value={value} label={'Copy '+label.toLowerCase()}/>}</dd></div>;
}
function Evidence({registration:r,progress}){
 return <section aria-label="Registration evidence" className="nn-receipt">
  <Message icon="check" title="Registration verified"><p>Finalized at block {BigInt(r.finalized_height).toLocaleString('en-US')}. The receipt and validator record agree on the validator and owner.</p></Message>
  <dl className="nn-register-fields"><Field label="Transaction" value={r.transaction_id} copy/></dl>
  <details><summary>View verification details</summary><dl className="nn-register-fields">
   <Field label="Transaction digest" value={r.transaction_digest}/>
   <Field label="Finalized block" value={r.block_digest}/>
   <Field label="State root" value={r.state_root} copy/>
   <Field label="Owner commitment" value={r.owner_wallet.full_commitment}/>
   <Field label="Request" value={progress.request_id}/>
   <Field label="Operation" value={progress.operation_id}/>
  </dl></details>
  <p>Your validator is registered. Bonding, membership and active validation are separate steps.</p>
 </section>;
}

function Status({flow,step,go}){
 const {progress:p,drive,requestWallet,review,reviewAccess,busy}=flow;
 if(p.registration)return <Evidence registration={p.registration} progress={p}/>;
 if(p.condition_code==='OWNER_WALLET_REQUIRED'){
  if(!flow.owner)return null;
  if(step!==3)return <Message icon="key" title="Validator identity ready"><p>Your keys stay on the selected computer. Next, choose the Wallet that will own this validator.</p>
   <button className="nn-text" onClick={()=>go(3)}>Review owner</button></Message>;
  return <Message icon="wallet" title="Check the owner Wallet">
   <p>Use the account above to prepare this validator’s registration. Wallet will ask for a signature separately.</p>
   <button className="nn-text" disabled={!!busy||!p.review_sha256} onClick={()=>drive('start')}>{busy==='start'?'Preparing registration…':'Use this Wallet'}</button>
  </Message>;
 }
 if(p.offer){
  if(step!==3)return <Message icon="key" title="Validator identity ready"><p>Check the address above. Your keys stay on the selected computer.</p>
   <button className="nn-text" onClick={()=>go(3)}>Review registration</button></Message>;
  if(!requestWallet)return <Message icon="wallet" title="Allow Wallet review"><p>Give NodeNetwork permission to request a transaction review. You’ll approve the registration separately in Wallet.</p>
   <button className="nn-text" onClick={reviewAccess}>Review NodeNetwork access</button></Message>;
  if(review==='wallet_review_requested')return <Message icon="wallet" title="Check Synergy Network Wallet"><p>Confirm the owner and validator address in Wallet. Portal will check for your decision automatically.</p></Message>;
  if(review==='wallet_approved')return <Message icon="wallet" title="Wallet approved"><p>Waiting for a finalized receipt and the matching validator record.</p></Message>;
  return <>
   {review==='wallet_declined'&&<Message title="Review declined"><p>Your validator identity is saved. You can reopen this request in Wallet.</p></Message>}
   {review==='wallet_review_interrupted'&&<Message title="Review interrupted"><p>Reopen the same request to finish in Wallet.</p></Message>}
   <p>Check the details and any network fee in Wallet. This request only registers your validator.</p>
   <div className="nn-actions"><button className="nn-action" disabled={!!busy} onClick={()=>drive('offer')}><Icon name="wallet" size={17}/> {busy==='offer'?'Opening Wallet…':'Review in Wallet'}</button></div>
  </>;
 }
 const [title,text]=conditions[p.condition_code]??(
  p.status==='REJECTED'?['Registration rejected','Review the recorded condition in Diagnostics before continuing.']:
  p.status==='CANCELLED'?['Setup cancelled','No registration has been verified for this request.']:
  p.stage==='installation'?['Installing node software','Portal will check the installed release before creating a validator identity.']:
  p.stage==='identity'?['Securing your validator identity','Your computer will retain the identity and prepare your registration.']:
  ['Checking registration','Portal will check the original request, finalized receipt and validator record.']);
 return <Message icon="activity" title={title}><p>{text}</p>
  {p.condition_code==='RECONCILE_REQUEST'&&p.review_sha256&&<button className="nn-text" disabled={!!busy} onClick={()=>drive('start')}>Resume setup</button>}
 </Message>;
}

export function CommunityRegistration({flow:f,step,go,target,selectedNetwork,permitted}){
 const {owner,progress:p,busy,problem}=f;
 if(!selectedNetwork)return <Message title="Select Synergy Testnet"><p>Choose Testnet 9969 from the network menu for community validator setup.</p></Message>;
 if(!f.native)return <Message icon="server" title="Open Portal Desktop"><p>Open NodeNetwork in the desktop dApp Hub to select your computer and register a validator. This preview cannot access your computer or request a signature.</p></Message>;
 if(!permitted||f.connected&&!f.readWallet)return <Message icon="shield" title="Review NodeNetwork access">
  <p>Allow network reads and access to your connected account. You can revoke either permission in Security.</p>
  <button className="nn-text" onClick={f.reviewAccess}>Review access</button></Message>;
 if(!target||!f.destination||!f.available)return <Message icon="server" title="Choose your validator computer">
  <p>Save the computer where you want the validator to run. Portal will check for an existing installation first.</p>
  <button className="nn-text" onClick={()=>go(0)}>Choose a computer</button></Message>;
 const computer=target.kind==='local'?'This computer':f.destination.roleAccount+'@'+target.host+(f.destination.port===22?'':':'+f.destination.port);
 const preview=p&&!p.active;
 const [issue,remedy]=problems[problem]??[];
 const [title,message]=conditions[p?.condition_code]??['Installation needs attention','Review your computer and check again.'];
 return <div className="nn-register" aria-busy={!!busy}>
  <dl className="nn-register-fields">
   <Field label="Computer" value={computer}/>
   {preview&&p.role_root&&<Field label="Install folder" value={p.role_root}/>}
   {preview&&p.release_id&&<Field label="Node release" value={p.release_id}/>}
   {owner&&<Field label="Owner Wallet" value={owner}/>}
   {p?.validator_id&&<Field label="Validator" value={p.validator_id} copy/>}
  </dl>
  {issue&&<Message title={issue} alert><p>{remedy}</p></Message>}
  {!owner&&(step===3||p?.condition_code==='OWNER_WALLET_REQUIRED'||problem==='owner')&&<Message icon="wallet" title={f.connected?'Select a Testnet account':'Connect the owner Wallet'}>
   <p>Use the Synergy Wallet that will own this validator. Connecting shares your public account. Registration requires a separate approval.</p>
   <button className="nn-text" onClick={f.connect}>{f.connected?'Choose Wallet':'Connect Wallet'}</button></Message>}
  {!p&&!problem&&<p role="status">Checking the computer and looking for a saved request…</p>}
  {preview&&!p.preflight_available&&<Message icon="server" title={title}><p>{message}</p>
   <button className="nn-text" onClick={()=>go(0)}>Review computer</button></Message>}
  {preview&&p.preflight_available&&!problem&&(step===1?<section>
   <h3>{p.installed?'Continue with installed software':'Ready to install'}</h3>
   <p>{p.installed?'Portal will check the existing software and keep your validator identity.':'Portal will copy and verify the signed node software, then create a validator identity on the selected computer. The installation uses the account and folder shown above.'}</p>
   <p>The private keys stay on that computer. {owner?'You’ll review the registration in Wallet before anything is submitted.':'You can connect the owner Wallet after creating the identity.'}</p>
   <button className="nn-action" disabled={!!busy} onClick={()=>f.drive('start')}>{busy==='start'?'Starting setup…':p.installed?'Continue setup':'Install and create identity'} <Icon name="chevron" size={17}/></button>
  </section>:<Message icon="download" title="Review the installation first"><p>Confirm the computer, release and owner before creating the validator identity.</p>
   <button className="nn-text" onClick={()=>go(1)}>Review installation</button></Message>)}
  {!problem&&p?.active&&<Status flow={f} step={step} go={go}/>}
  {p?.active&&!p.registration&&<details><summary>Setup details</summary><dl className="nn-register-fields">
   <Field label="Request" value={p.request_id}/><Field label="Status" value={p.status}/>
   <Field label="Condition" value={p.condition_code}/>{p.operation_id&&<Field label="Operation" value={p.operation_id}/>}</dl></details>}
  {!p?.registration&&<div className="nn-actions">
   {problem==='owner'&&<button className="nn-link" onClick={f.connect}>Choose Wallet</button>}
   <button className="nn-link" disabled={!!busy} onClick={()=>f.drive('status')}>{busy==='status'?'Checking…':'Check status'}</button>
  </div>}
 </div>;
}
