import {Children,useRef,useState} from 'react';
import {WorkspaceIcon as Icon} from './WorkspaceUI.jsx';

const steps=[
 ['server','Your machine','Choose a computer','Use a computer you control that can stay online. You can also just follow the network.'],
 ['download','Installation','Check your software','Review the software and the space it needs. If you already have a validator, inspect it before making changes.'],
 ['key','Identity','Protect your validator','Keep your private keys on your computer. You can check your public identity here without sharing a password.'],
 ['wallet','Registration & bond','Register with your Wallet','Registration links your Wallet to your validator. Your bond is a separate decision.'],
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

export function WorkspaceMonitoring({target,permitted,onNavigate}){
 return <section className="nn-card nn-path">
  <header><h2>How validation works</h2></header>
  <div className="nn-guidance"><Icon name="info"/><div><strong>{!permitted?'Public reads are off':!target?'No computer selected':'Check your computer for current progress'}</strong>
   <p>This guide describes the process. A network connection alone doesn’t mean you’re voting.</p></div></div>
  <ol>{stages.map(([name,text],i)=><li key={name}><span>{i+1}</span><div><strong>{name}</strong><p>{text}</p></div></li>)}</ol>
  <div className="nn-actions"><button className="nn-action" onClick={()=>onNavigate(target?'operations':'setup')}>{target?'Inspect my node':'Set up a validator'}<Icon name="chevron" size={16}/></button>
  {target&&<button className="nn-link" onClick={()=>onNavigate('logs')}>View activity</button>}</div>
 </section>;
}

export function WorkspaceSetup({children,target,profile,permitted,onNavigate,controls,openWallet}){
 const [step,setStep]=useState(0), heading=useRef(null);
 const [machine,roles,identity,history,software]=Children.toArray(children);
 const testnet=Number(profile?.chainId)===9969;
 function go(next){
  setStep(next);
  requestAnimationFrame(()=>{
   heading.current?.focus({preventScroll:true});
   heading.current?.closest('.main-content')?.scrollTo({top:0});
  });
 }
 return <div className="wf-layout nn-guide">
  <aside className="wf-rail card">
   <div className="nn-rail-intro"><span className="nn-kicker">Setup guide</span><strong>Validator</strong><small>{profile?.name} · {profile?.chainId}</small></div>
   <nav className="wf-steps" aria-label="Setup steps">{steps.map(([icon,label],i)=>
    <button type="button" key={label} className={'wf-step '+(step===i?'active':'')} aria-current={step===i?'step':undefined} onClick={()=>go(i)}>
     <Icon name={icon} size={18}/><span>{label}</span>{step===i&&<Icon name="chevron" size={15}/>}
    </button>)}</nav>
   <div className="nn-rail-note"><Icon name="shield"/><p>Only approve actions you recognize. Portal never needs your recovery phrase.</p></div>
  </aside>
  <section className="wf-main card">
   <header className="nn-stephead"><div className="nn-stepmeter" aria-hidden="true">{steps.map((s,i)=><i key={s[1]} className={step===i?'here':''}/>)}</div>
    <div className="nn-kicker">Guide · {step+1} of {steps.length}</div><h2 ref={heading} tabIndex={-1}>{steps[step][2]}</h2><p>{steps[step][3]}</p></header>
   <div className="wf-main-body">
    <div hidden={step!==0}>{machine}<details><summary>About the validator role</summary>{roles}</details></div>
    <div hidden={step!==1}>
     {!target&&<div className="nn-guidance"><Icon name="server"/><div><strong>Choose a computer for installation</strong><p>You can review software without choosing one.</p><button className="nn-text" onClick={()=>go(0)}>Choose a computer</button></div></div>}
     {software}{controls}
    </div>
    <div hidden={step!==2}>{identity}<details><summary>Previously saved files</summary>{history}</details></div>
    <div hidden={step!==3}>
     <div className="nn-bond"><Icon name="wallet" size={26}/><div><small>{testnet?'Testnet validator bond':'Selected network'}</small><strong>{testnet?'50,000 tSNRG':profile?.name}</strong></div></div>
     {testnet?<><p>Registration comes first. The bond locks your own test tokens while you participate. Keep enough available to cover fees.</p>
      <div className="nn-guidance"><Icon name="info"/><div><strong>Registration isn’t available in this build</strong>
       <p>Portal can review your public identity. It can’t submit a new validator registration or lock a bond yet. Don’t send funds to an address to join.</p></div></div>
      {openWallet&&<button className="nn-link" onClick={openWallet}>View my Wallet <Icon name="wallet" size={16}/></button>}</>:<p>Select Synergy Testnet 9969 in the network menu to review the community bond.</p>}
    </div>
    <div hidden={step!==4}><WorkspaceMonitoring {...{target,permitted,onNavigate}}/></div>
   </div>
   <div className="wf-footer"><button className="nn-link" disabled={!step} onClick={()=>go(step-1)}>Back</button>
    <small>Changing pages never authorizes an action.</small>
    <button className="nn-action" onClick={()=>step===steps.length-1?onNavigate('overview'):go(step+1)}>{step===steps.length-1?'Overview':'Next'}<Icon name="chevron" size={16}/></button></div>
  </section>
 </div>;
}
