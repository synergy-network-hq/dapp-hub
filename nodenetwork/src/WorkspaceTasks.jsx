import {Children,useCallback,useEffect,useRef,useState} from 'react';
import {useCommunityRegistration} from './useCommunityRegistration.js';
import {CommunityRegistration} from './CommunityRegistration.jsx';
import {WorkspaceIcon as Icon} from './WorkspaceUI.jsx';

const steps=[
 ['server','Your machine','Choose a computer','Use a computer you control that can stay online. You can also just follow the network.'],
 ['download','Installation','Review your installation','Check the computer and owner before installing the validator software.'],
 ['key','Identity','Protect your validator','Keep your private keys on your computer. You can check your public identity here without sharing a password.'],
 ['wallet','Registration','Register with your Wallet','Registration links your Wallet to your validator. Your bond is a separate decision.'],
 ['activity','Participation','Follow your progress','See what happens after registration and where to check on your validator.']
];
const stages=[
 ['Installation','Portal checks the package and installs the software on your computer.'],
 ['Registration','Your Wallet authorizes the link to your validator.'],
 ['Bond','Your Wallet locks the required funds once.'],
 ['Private connection','The node connects to the validator network automatically.'],
 ['Network access','The node checks that it can reach the services it needs.'],
 ['Catching up','Your node downloads and verifies the latest network data.'],
 ['Diagnostics','Health checks continue in the background without delaying membership.'],
 ['Membership','The network records when your validator can start voting.'],
 ['Active validation','Your node begins carrying out its assigned duties.']
];

export function WorkspaceMonitoring({target,permitted,onNavigate,progress}){
 const installed=progress?.validator_id||progress?.installed;
 const observed=[installed?'Installation verified':progress?.stage==='installation'?'In progress':'Unchecked',
  progress?.registration?'Registration verified':progress?.offer?'Wallet review required':progress?.stage==='registration'?'In progress':'Unchecked'];
 return <section className="nn-card nn-path">
  <header><h2>How validation works</h2></header>
  <div className="nn-guidance"><Icon name="info"/><div><strong>{!permitted?'Public reads are off':!target?'No computer selected':'Check your computer for current progress'}</strong>
   <p>This guide describes the process. A network connection alone doesn’t mean you’re voting.</p></div></div>
  <ol>{stages.map(([name,text],i)=><li key={name}><span>{i+1}</span><div><strong>{name}</strong>{progress&&<div className="nn-observation">{observed[i]??"Not verified"}</div>}<p>{text}</p></div></li>)}</ol>
  <div className="nn-actions"><button className="nn-action" onClick={()=>onNavigate(target?'operations':'setup')}>{target?'Inspect my node':'Set up a validator'}<Icon name="chevron" size={16}/></button>
  {target&&<button className="nn-link" onClick={()=>onNavigate('logs')}>View activity</button>}</div>
 </section>;
}

// Presentation only: the host supplies this receipt after the actual native
// extension activation succeeds. An installed receipt, Tauri flag or local
// permission alone is not an authenticated engineering activation.
export function EngineeringSetupDiagnostics({step,n,native,permitted,engineeringActivation,software,controls,identity,history}){
 const installed=n?.engineeringNode?.installed;
 const digest=engineeringActivation?.releaseSha256;
 const version=engineeringActivation?.version;
 const active=native===true&&permitted===true&&!n?.recoverySuspended&&
  typeof digest==='string'&&/^[a-f0-9]{64}$/.test(digest)&&typeof version==='string'&&version.length>0&&
  installed?.releaseSha256===digest&&installed?.version===version&&
  n?.installedVersions?.node===version&&n?.activationIds?.node===`engineering-${digest}`;
 if(!active)return null;
 if(step===1)return <details><summary>Engineering software diagnostics</summary>{software}{controls}</details>;
 if(step===2)return <details><summary>Engineering saved-identity diagnostics</summary>{identity}{history}</details>;
 return null;
}

export function WorkspaceSetup({children,target,profile,permitted,onNavigate,controls,n,openWallet,targetScopeCurrent,targetSupported,selectedNetwork,engineeringActivation}){
 const [step,setStep]=useState(0), heading=useRef(null);
 const [machine,roles,identity,history,software]=Children.toArray(children);
 const testnet=Number(profile?.chainId)===9969;
 const flow=useCommunityRegistration({n,target,profile,permitted,targetScopeCurrent,targetSupported,selectedNetwork,enabled:testnet});
 const complete=[!!target&&targetSupported,!!flow.progress?.validator_id||!!flow.progress?.installed,!!flow.progress?.validator_id,!!flow.progress?.registration,false];
 const resumed=useRef(null);
 const go=useCallback(next=>{
  setStep(next);
  requestAnimationFrame(()=>{
   heading.current?.focus({preventScroll:true});
   heading.current?.closest('.main-content')?.scrollTo({top:0});
  });
 },[]);
 const request=flow.progress?.active?flow.progress.request_id:null;
 const hasIdentity=!!flow.progress?.validator_id;
 const stage=flow.progress?.stage;
 useEffect(()=>{
  if(!request||resumed.current===request)return;
  resumed.current=request;
  if(step===0)go(hasIdentity||stage==='registration'?3:stage==='identity'?2:1);
 },[go,request,step,stage,hasIdentity]);
 return <div className="wf-layout nn-guide">
  <aside className="wf-rail card">
   <div className="nn-rail-intro"><span className="nn-kicker">Validator setup</span><strong>Validator</strong><small>{profile?.name} · {profile?.chainId}</small></div>
   <nav className="wf-steps" aria-label="Setup steps">{steps.map(([icon,label],i)=>
    <button type="button" key={label} className={'wf-step '+(step===i?'active':'')} aria-current={step===i?'step':undefined} onClick={()=>go(i)}>
     <Icon name={icon} size={18}/><span>{label}</span>{complete[i]?<Icon className="nn-finished" aria-label="Complete" name="check" size={15}/>:step===i&&<Icon name="chevron" size={15}/>}
    </button>)}</nav>
   <div className="nn-rail-note"><Icon name="shield"/><p>Only approve actions you recognize. Portal never needs your recovery phrase.</p></div>
  </aside>
  <section className="wf-main card">
   <header className="nn-stephead"><div className="nn-stepmeter" aria-hidden="true">{steps.map((s,i)=><i key={s[1]} className={step===i?'here':''}/>)}</div>
    <div className="nn-kicker">Step {step+1} of {steps.length}</div><h2 ref={heading} tabIndex={-1}>{steps[step][2]}</h2><p>{steps[step][3]}</p></header>
   <div className="wf-main-body">
    <div hidden={step!==0}>{machine}<details><summary>About the validator role</summary>{roles}</details></div>
    {step>0&&step<4&&<CommunityRegistration {...{flow,step,go,target,selectedNetwork,permitted}}/>}
    {step===3&&testnet&&(openWallet||n?.navigate)&&<button className="nn-link" onClick={openWallet||(()=>n.navigate('wallet'))}>View my Wallet <Icon name="wallet" size={16}/></button>}
    <EngineeringSetupDiagnostics {...{step,n,native:flow.native,permitted,engineeringActivation,software,controls,identity,history}}/>
    {step===4&&<WorkspaceMonitoring {...{target,permitted,onNavigate}} progress={flow.problem?null:flow.progress}/>}
   </div>
   <div className="wf-footer"><button className="nn-link" disabled={!step} onClick={()=>go(step-1)}>Back</button>
    <small>{flow.progress?.registration?'Registration verified':flow.progress?.active?'Your setup request is saved.':'Changing pages never authorizes an action.'}</small>
    <button className="nn-action" onClick={()=>step===steps.length-1?onNavigate('overview'):go(step+1)}>{step===steps.length-1?'Overview':'Next'}<Icon name="chevron" size={16}/></button></div>
  </section>
 </div>;
}
