import {WorkspaceIcon as Icon} from './WorkspaceUI.jsx';
import {NetworkVisual} from './NetworkVisual.jsx';
import {ActivityPanel,ValidatorRing} from './ActivityPanel.jsx';
import {workspaceOverviewState} from './workspace-overview.js';
import {formatCount as fmt} from './network-activity.js';

export function WorkspaceOverview({observation,permitted,target,profile,activity,summary,head,onNavigate,onRefresh,refreshing,children}){
 const state=workspaceOverviewState({observation,permitted,target});
 const machine=target?.kind==='local'?'This computer':target?.host;
 const block=permitted?head??state.height:null;
 const testnet=Number(profile.chainId)===9969;
 const label=machine?'Machine selected':'Community validator';
 const rows=activity?.data;
 const last=rows?.at(-1);
 return <div className="nn-home">
  <section className="nn-welcome">
   <NetworkVisual/>
   <div className="nn-intro">
    <div className="nn-kicker"><Icon name={machine?'server':'globe'} size={15}/>{label}</div>
    <h1>{machine?'Check your validator':'Run your own validator'}</h1>
    <p>{machine?<>Inspect <bdi>{machine}</bdi> to see what’s installed and whether your validator is participating.</>:
      'Help confirm transactions on Synergy. Choose a computer, protect your keys and register with your Wallet.'}</p>
    <div className="nn-actions"><button className="nn-action" onClick={()=>onNavigate(machine?'operations':'setup')}>{machine?'Inspect my node':'Set up a validator'}<Icon name="chevron" size={17}/></button>
    <button className="nn-link" onClick={()=>onNavigate(machine?'setup':'monitoring')}>{machine?'Continue setup':'How it works'}</button></div>
   </div>
  </section>
  <section className="nn-stats" aria-label="Public network and setup">
   {[
    ['activity',block==null&&last?'Indexed block':testnet?'Reported block':'Public block',block==null&&!last?(permitted?'Waiting for data':'Permission needed'):fmt(block??last.height),profile.name+' · '+profile.chainId],
    ['calendar','Indexed epoch',last?fmt(last.epoch):'Unavailable',last?'At indexed block '+fmt(last.height):'From Atlas'],
    ['wallet',testnet?'Validator bond':'Network',testnet?'50,000 tSNRG':profile.name,testnet?'Locked when you join':'Selected for viewing'],
    ['server','Your machine',machine||'Choose a machine',machine?'Check status':'Start setup',machine?'operations':'setup']
   ].map(([icon,title,value,detail,destination])=><div key={icon}>
     <div className="nn-label"><Icon name={icon} size={16}/>{title}</div>
     <strong title={String(value)}>{value}</strong>
     {destination?<button className="nn-text" onClick={()=>onNavigate(destination)}>{detail} <Icon name="chevron" size={13}/></button>:<small>{detail}</small>}
   </div>)}
  </section>
  <div className="nn-metrics"><ActivityPanel {...{activity,onRefresh,refreshing}}/><ValidatorRing summary={summary}/></div>
  {children}
 </div>;
}
