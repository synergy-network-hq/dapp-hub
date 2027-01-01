import {useEffect,useRef,useState} from 'react';
import {communityNativeAvailable,nodeNetworkController,walletRegistrationStatus} from './native-services.js';
import {communityTarget,ownerRef,readProgress,retryDelay,terminalStatus,walletAddress} from './community-registration.js';

const base={progress:null,busy:'',problem:'',review:''};
const canPoll=(p,review)=>p?.active&&!terminalStatus(p.status)&&!['OWNER_WALLET_REQUIRED','RECONCILE_REQUEST'].includes(p.condition_code)&&(!p.offer||review==='wallet_review_requested'||review==='wallet_approved');
const startParameters=(p,owner)=>({
 role:'validator',chain_id:'9969',...(owner?{owner_wallet:ownerRef(owner)}:{}),review_sha256:p.review_sha256,
 ...(p.active?{request_id:p.request_id}:{})
});

// Each run owns its own timers and continuations. Closing this view only
// detaches the observer. Native custody and the installation journal persist.
export function useCommunityRegistration({n,target,profile,permitted,targetScopeCurrent,targetSupported,selectedNetwork,enabled}){
 const native=communityNativeAvailable();
 const connection=n?.wallet?.connection;
 const readWallet=n?.permit('node','readWallet')===true;
 const requestWallet=n?.permit('node','requestTransactions')===true;
 const revision=n?.wallet?.connectionRevision;
 const owner=readWallet&&connection?.chainId==='synergy:9969'&&walletAddress(connection.address)?connection.address:null;
 const destination=communityTarget(target);
 const available=enabled&&native&&permitted&&targetSupported&&selectedNetwork&&!!destination&&!n?.recoverySuspended;
 const key=JSON.stringify([available,destination,profile.id,profile.chainId,profile.genesisHash,profile.nic,profile.profileSet,
  profile.rpc,n?.walletConsentSession,owner,revision,readWallet,requestWallet,n?.activationIds?.node,n?.engineeringNode?.installed?.releaseSha256]);
 const [view,setView]=useState(base);
 const run=useRef(null);
 const latest=useRef(null);
 latest.current={key,n,targetScopeCurrent};
 useEffect(()=>{
  if(!available)return;
  const abort=new AbortController();
  const live=()=>{
   const l=latest.current;
   if(abort.signal.aborted||l.key!==key||!l.targetScopeCurrent()||l.n.recoverySuspended)return false;
   return !owner||(l.n.permit('node','readWallet')&&l.n.wallet.isCurrentConnection(revision,owner,'synergy:9969'));
  };
  const mayReview=()=>live()&&owner&&requestWallet&&latest.current.n.permit('node','requestTransactions');
  let progress=null,timer,executing=false,attempt=0,review='',uncertain=false;
  const render=(busy='',problem='')=>{
   if(live())setView({key,progress,busy,problem,review});
  };
  function schedule(){
   if(!live())return;
   clearTimeout(timer);
   timer=setTimeout(()=>drive('status'),retryDelay(attempt++));
  }
  async function accept(value,started){
   const next=await readProgress(value,{profile,owner,prior:progress,started});
   if(!live())return;
   if(progress?.condition_code!==next.condition_code||progress?.status!==next.status)attempt=0;
   if(!next.offer||next.offer.requestSha256!==progress?.offer?.requestSha256)review='';
   progress=next;
   uncertain=false;
  }
  async function drive(action){
   if(executing||!live())return;
   const start=action==='start',offer=action==='offer';
   if(start&&(!progress?.review_sha256||uncertain||
      (progress.active?!(progress.condition_code==='RECONCILE_REQUEST'||(progress.condition_code==='OWNER_WALLET_REQUIRED'&&owner)):!progress.preflight_available)))return;
   if(offer&&(!progress?.offer||!mayReview()||['wallet_review_requested','wallet_approved'].includes(review)))return;
   clearTimeout(timer);
   executing=true;
   const busy=action==='status'&&progress?.active?'':action;
   render(busy);
   try{
    if(offer){
     const result=await latest.current.n.wallet.requestValidatorRegistration(progress.offer,{signal:abort.signal});
     if(!mayReview())return;
     if(result?.requestSha256!==progress.offer.requestSha256||
       !['wallet_review_requested','wallet_declined','wallet_approved'].includes(result.status))throw Error('UNKNOWN_REVIEW');
     review=result.status;
     attempt=0;
    }else{
     const operation=start?'provision.start':'provision.status';
     const params=start?startParameters(progress,progress.condition_code==='RECONCILE_REQUEST'&&!(progress.owner_wallet||progress.selected_owner)?null:owner):{
      ...(progress?.active?{request_id:progress.request_id}:{}),...(owner?{owner_wallet:ownerRef(owner)}:{})
     };
     if(start)uncertain=true;
     const reply=await nodeNetworkController(destination,operation,params);
     if(!live())return;
     await accept(reply,start);
     if(!live())return;
     if(progress.offer&&mayReview()){
      const result=await walletRegistrationStatus(destination,progress.offer.requestSha256);
      if(!mayReview())return;
      review=result.status;
      if(result.progress)await accept(result.progress,true);
     }
    }
    render();
    if(canPoll(progress,review)||(start&&progress?.condition_code==='OWNER_WALLET_REQUIRED'&&owner&&!progress.review_sha256))schedule();
   }catch(error){
    if(!live())return;
    const mismatch=error?.message==='OWNER_CHANGED';
    if(mismatch)progress=null;
    if(start&&!progress?.active)progress=null;
    const invalid=mismatch||error?.message==='UNVERIFIED_RESPONSE';
    render('',mismatch?'owner':invalid?'evidence':offer?'wallet':start||uncertain?'uncertain':'read');
    if(!invalid&&!offer&&(progress?.active||uncertain))schedule();
   }finally{executing=false;}
  }
  run.current={key,drive};
  void drive('status');
  return ()=>{abort.abort();clearTimeout(timer);if(run.current?.key===key)run.current=null;};
 },[key]);
 const active=key===view.key?view:base;
 return {...active,owner,readWallet,requestWallet,native,available,destination,connected:!!connection,
  drive:action=>{if(run.current?.key===key)void run.current.drive(action);},
  connect:()=>n.wallet.openConnection(),reviewAccess:()=>n.navigate('security/node')};
}
