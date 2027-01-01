import {R1ValidatorIdentity} from './R1ValidatorIdentity.jsx';
import {r1ManagedKeyCreationRequest,r1ManagedKeyStatusRequest,correlateR1SealedKeyReceipt,correlateR1ManagedKeyStatus} from '../../shared/data-view/src/r1-managed-key-contract.js';
import {vpnRenewalRecoveryView} from './vpn-renewal-recovery.js';
import {RetainedInfrastructureNotice,isPublicProvisioningProfile,sentryRecoveryEnabled} from './NetworkProvisioning.jsx';
import {legacyPeerKeyView,legacyPeerPreflightView,legacyPeerRetirementView} from './legacy-peer-preflight.js';
import {legacyGatewayPlanTarget,legacyGatewayServiceView,legacyGatewayRemovalView} from './legacy-gateway-plan.js';
import {runtimeProbeView} from './runtime-probe.js';
import {operatorAuthView,operatorAuthMessage,operatorCredentialView,operatorCredentialMessage,localOperatorResult} from './operator-auth.js';
import {ConsensusObservation} from './ConsensusObservation.jsx';
import {CurrentFleetConsensus} from './CurrentFleetConsensus.jsx';
import {GatewayAdmission} from './GatewayAdmission.jsx';
import {gatewayAdmissionView,gatewayCapability} from './gateway-admission.js';
import {GatewayTarget} from './GatewayTarget.jsx';
import {gatewayTargetView,gatewayTargetCapability,gatewayInstallParameters,gatewayProfileConfiguration,gatewayInstallView,gatewayInstallStatusView} from './gateway-target.js';
import {CustodyStatus} from './CustodyStatus.jsx';
import {IdentityPreflight} from './IdentityPreflight.jsx';
import {custodyStatusObservation} from './custody-status.js';
import {identityPreflightObservation,identityGenerationObservation} from './identity-preflight.js';
import {recoveryPreflightObservation} from './recovery-handoff.js';
import {targetHealthObservation,nodeServiceRegistrationObservation,serviceActionLabel} from './target-health.js';
import {targetInventoryObservation} from './removal-preflight.js';
import {TargetInventoryEvidence} from './Offboarding.jsx';
import {VpnStatus} from './VpnStatus.jsx';
import {vpnStatusObservation} from './vpn-status.js';
import {bootstrapObservation} from './bootstrap-observation.js';
import {TreasurySend} from './TreasurySend.jsx';
import {TreasuryFormation} from './TreasuryFormation.jsx';
import GovernedActivation from './GovernedActivation.jsx';
import GovernedMembership from './GovernedMembership.jsx';
import WalletRelease from './WalletRelease.jsx';
import ControlRestoration from './ControlRestoration.jsx';
import {FleetReadiness} from './FleetReadiness.jsx';
import {GuestHosts} from './GuestHosts.jsx';
import {TransportFormation} from './TransportFormation.jsx';
import {useEffect,useRef,useState} from 'react';
import {nodeNetworkIdentityProofFile,nodeNetworkObserveUpgrade,nodeNetworkLegacyGatewayPlan,nodeNetworkReconcileContinuation,nodeNetworkController,nodeNetworkBootstrap,exportNodeNetworkPublicArtifact,stageNodeNetworkSignedGenesis,stageNodeNetworkAuthorization,prepareNodeNetworkGenesis,exportNodeNetworkGenesis,stageNodeNetworkUpdate,nodeNetworkVpn,nodeNetworkGuest,rollbackBareNodeBootstrap,nodeNetworkSelectGuest,nodeNetworkConfigureGuest} from './native-services.js';
import {Card,Detail,ErrorMessage,Table} from '@synergy-network/portal-native/dapp-sdk';
import {invalidateVpnMutationObservations,bootPolicyParameters,bootPolicyView,bootPolicyStatusView,vpnStopView,vpnStopStatusView,vpnResumeView,vpnResumeStatusView,controllerDraftScope,retainedUpdateStageReceipt} from './operator-workflow.js';
import {formationView,formationStatusView,genesisBindingView,genesisStageView,existingGenesisStageView,publicExportView} from './formation-workflow.js';
import {networkFormationView} from './network-formation.js';
import {installParameters} from './nodeNetwork.js';
import {updateStageView,authorizationView,acceptedReview,approvedReviewScope,checkedTarget,diagnosticsView,identityStatusView,identityView,isTestnetFormation,vpnView,vpnDiagnosticsView,unusedVpnCancellationView,workflowGate} from './operator-workflow.js';

const MUTATIONS=new Set(['r1_identity_generate','gateway_install','gateway_target_generate','gateway_target_commission','gateway_admission_prepare','gateway_admission_sign','network_formation_prepare','network_formation_sign','authorization_stage','bootstrap','install','identity_generate','formation_prepare','genesis_stage','genesis_stage_existing','genesis_bind','commission','register','vpn_stop','vpn_resume','boot_policy','vpn_enroll','start','stop','restart','upgrade','uninstall']);
const PREFLIGHTS=new Set(['install_preflight','upgrade_preflight','uninstall_preflight']);
const LEGACY_SENTRY_ACTIONS={
 legacy_sentry_plan:'Inspect legacy relayer',
 legacy_sentry_stop:'Stop legacy relayer',
 legacy_sentry_retire:'Remove reviewed legacy installation',
};
const RPC_ACTIONS={
 sentry_access:'Review Sentry VPN access',
 repair_controller_ssh:'Repair staged Sentry controller connection',
 sentry_install_preflight:'Verify Sentry installation',sentry_install:'Install Sentry',
 sentry_status:'Read Sentry commissioning and VPN binding',
 sentry_commission:'Review signed Sentry commissioning',
 gateway_route_update:'Review public Sentry routes',gateway_route_status:'Verify applied gateway route',
 gateway_start_not_applied:'Check whether the earlier gateway start was applied',
 validator_ingress_update:'Review private validator RPC ingress',validator_ingress_status:'Verify applied private ingress',
 validator_ingress_start:'Start private RPC ingress',validator_ingress_stop:'Stop private RPC ingress',
};
for (const operation of ['legacy_sentry_stop','legacy_sentry_retire','sentry_install','sentry_commission',
 'repair_controller_ssh','gateway_route_update','validator_ingress_update','validator_ingress_start','validator_ingress_stop']) MUTATIONS.add(operation);
function isLegacySentryTarget(target){
 return target.kind==='remote'&&!target.guest&&(target.port||22)===22&&target.root==='/opt/synergy'
  &&['94.72.117.108','209.145.48.117'].includes(target.host);
}
const LABELS={vpn_renew_inspect:'Unused VPN refresh key observation',vpn_renew_cancel_unused:'Unused VPN refresh key cancellation verified',vpn_provider_inspect:'Original VPN provider observation',upgrade_observation:'Exact original upgrade state',chain1266_retire:'Review retired Chain 1266 installation',chain1266_retirement_status:'Read Chain 1266 retirement status',chain1266_relocate_records:'Relocate Chain 1266 logs and release files',chain1266_relocation_records_status:'Verify relocated Chain 1266 records',chain1266_relocate:'Relocate Chain 1266 custody and history',chain1266_relocation_status:'Verify relocated Chain 1266 files',legacy_gateway_root_retire:'Review obsolete Canary root removal',legacy_gateway_service_status:'Read obsolete Canary service status',legacy_gateway_service_stop:'Review stop of obsolete Canary services',legacy_peer_retire:'Retire obsolete VPN peer',legacy_peer_retire_status:'Verify original peer retirement',legacy_peer_key_read:'Verify legacy VPN peer key',legacy_peer_preflight:'Review exact legacy peer account prerequisites',legacy_gateway_plan:'Read obsolete Canary retirement plan',operator_auth_status:'Read local operator authentication',operator_auth_load:'Load selected existing SSH credential',upgrade_native_preflight:'Verify candidate Linux origin and crypto smoke',gateway_install_status:'Verify original gateway installation',gateway_install_preflight:'Verify staged gateway software',gateway_install:'Install gateway software',gateway_target_preflight:'Verify signed gateway origin',gateway_target_status:'Read gateway custody',gateway_target_generate:'Generate fresh local gateway custody',gateway_target_export:'Read public gateway enrollment',gateway_target_commission:'Commission gateway custody',gateway_target_reconcile:'Reconcile original gateway request',gateway_admission_status:'Read gateway admission',gateway_admission_prepare:'Prepare exact gateway admission',gateway_admission_sign:'Sign exact gateway admission once',gateway_admission_export:'Read public gateway admission export',gateway_admission_reconcile:'Reconcile exact gateway request',boot_policy:'Change exact service boot policy',boot_policy_status:'Read or reconcile boot policy',bare_bootstrap_rollback:'Remove exact bare bootstrap',update_stage:'Select, approve and stage exact new master',network_formation_prepare:'Prepare unsigned engineering Genesis',network_formation_status:'Read or reconcile network formation',network_formation_sign:'Review and sign exact Genesis once',network_formation_export:'Export verified signed Genesis files',authorization_stage:'Stage exact approved formation authorization',authorization_status:'Read or reconcile staged authorization',target:'Inspect target',bootstrap:'Enroll clean host controller',install_preflight:'Verify staged installation',install:'Install approved node',identity_preflight:'Verify signed Genesis for custody',identity_generate:'Generate fresh APQE custody',identity_status:'Check pending APQE custody',formation_status:'Read or recover prepared identity',formation_preflight:'Review approved formation context',formation_prepare:'Prepare fresh APQE identity',formation_export:'Export public registration',genesis_stage:'Select signed Genesis authority folder',genesis_stage_existing:'Verify and stage existing network Genesis',genesis_binding_preflight:'Verify signed Genesis and identity',genesis_bind:'Bind existing identity to verified Genesis',bound_export:'Export bound public enrollment',commission:'Verify and commission custody',register:'Register services',vpn_enroll:'Enroll and start node VPN',vpn_resume:'Resume existing VPN only',vpn_resume_status:'Read or reconcile VPN resume',vpn_stop_status:'Read or reconcile VPN stop',vpn_stop:'Stop node VPN only',vpn_diagnostics:'Read VPN diagnostics',vpn_reconcile:'Reconcile original VPN enrollment',vpn_revoke:'Cancel exact provider setup key',vpn_cancel_unused:'Verify and cancel unused VPN attempt',vpn_retire:'Retire exact VPN peer',vpn_status:'Read VPN status',start:'Start validator',health:'Read target health',inventory:'Read installation inventory',diagnostics:'Read host diagnostics',stop:'Stop validator',restart:'Restart validator',recovery_preflight:'Check recovery readiness',upgrade_preflight:'Verify staged update',upgrade:'Apply approved update',uninstall_preflight:'Review removal scope',uninstall:'Remove installation'};

export function NodeController({target,form,setForm,networkProfile=null,selectedChainId,permitted,tab,master,localSupported,operatorCredentialSupported=false,onSelectTarget,onOpenDiagnostics,targetScopeCurrent=()=>permitted}){
 const [operator,setOperator]=useState('');
 const [state,setState]=useState(null),[pending,setPending]=useState(null),[error,setError]=useState(''),[results,setResults]=useState({}),[latest,setLatest]=useState(null),[review,setReview]=useState(null),[confirmation,setConfirmation]=useState('');
 const [networkReview,setNetworkReview]=useState(null);
 const [identityReview,setIdentityReview]=useState(null);
 const [formationReview,setFormationReview]=useState(null),[formationRecord,setFormationRecord]=useState(null),[bindingReview,setBindingReview]=useState(null);
 const testnetFormation=isTestnetFormation({chain_id:form.chain_id||selectedChainId},formationRecord,networkReview);
 const active=useRef(true),locked=useRef(false);
 useEffect(()=>{active.current=true;return()=>{active.current=false;};},[]);
 const targetKey=JSON.stringify(target);
 const scopeKey=controllerDraftScope(targetKey,permitted,form);
 const stagedAdoption=useRef(null),resetScope=useRef(scopeKey);
 const scopeContext=useRef({key:scopeKey});
 if(scopeContext.current.key!==scopeKey)scopeContext.current={key:scopeKey};
 const isCurrent=scope=>active.current&&scope===scopeContext.current&&targetScopeCurrent();
 useEffect(()=>{const retained=retainedUpdateStageReceipt(stagedAdoption.current,resetScope.current,scopeKey);stagedAdoption.current=null;resetScope.current=scopeKey;setState(null);setResults({});setLatest(retained);setPending(null);setReview(null);setConfirmation('');setIdentityReview(null);setFormationReview(null);setFormationRecord(null);setBindingReview(null);locked.current=false;},[scopeKey]);
 useEffect(()=>{setNetworkReview(null);},[targetKey]);
 const localResult=latest?localOperatorResult(latest.operation,latest.response):null;
 const gatewayBoot=state?.installed_role==='rpc_gateway';
 const bootRuntime=gatewayBoot?'RPC relay':'validator';
 const labelFor=operation=>serviceActionLabel(operation,{installed_role:state?.installed_role??results.target?.response?.installed_role})??LEGACY_SENTRY_ACTIONS[operation]??RPC_ACTIONS[operation]??LABELS[operation];
 const gateFor=operation=>workflowGate({target,state,permitted,operation,form,review,confirmation,vpnStatus:results.vpn_status?.response,identityReview,formationReview,formationRecord,bindingReview,networkReview});

 async function perform(operation,parameterOverride){
  const scope=scopeContext.current;
  const repairGatewayController=operation==='authorization_stage'&&parameterOverride?.recoverGatewayController===true&&canRepairGatewayController;
  if(!permitted||locked.current)return;
  if(!targetScopeCurrent()){setError('The selected target scope changed. Inspect the original target before another operation.');return;}
  let parameters={};
  try{
   if(Object.hasOwn(LEGACY_SENTRY_ACTIONS,operation)){
    if(!isLegacySentryTarget(target))throw Error('Select one of the assigned legacy Sentries.');
   }else if(['chain1266_retire','chain1266_retirement_status','chain1266_relocate_records','chain1266_relocation_records_status','chain1266_relocate','chain1266_relocation_status','legacy_gateway_root_retire','legacy_gateway_service_status','legacy_gateway_service_stop','legacy_gateway_plan','legacy_peer_preflight','legacy_peer_key_read','legacy_peer_retire','legacy_peer_retire_status'].includes(operation)){
    if(!legacyGatewayPlanTarget(target,operator))throw Error('Select the pinned legacy gateway and its existing root account for the exact legacy scope review.');
   }else if(operation==='operator_auth_status'||operation==='operator_auth_load'){
    if(target.kind!=='remote'||target.guest)throw Error('Select a physical remote target for local operator readiness.');
    if(operation==='operator_auth_load'&&!operatorCredentialSupported)throw Error('Existing Keychain credential activation requires the native macOS app.');
   }else if(operation==='authorization_stage'){
    if((!state&&!repairGatewayController)||!operator||!(/^[A-Za-z][A-Za-z0-9_-]{0,31}$/.test(operator)))throw Error('Inspect the target and enter its existing administrative account.');
   }else if(operation==='bootstrap'){
    if(state||!operator||!(/^[A-Za-z][A-Za-z0-9_-]{0,31}$/.test(operator))||(target.kind==='local'&&!localSupported))throw Error('Select a supported clean host and enter its existing administrative account.');
    parameters=networkProfile?.role==='rpc_gateway'?gatewayInstallParameters(form,networkProfile):installParameters(form);
   }else if(operation==='sentry_access'){
    if(target.kind!=='remote'||target.guest||state?.installed_role==='rpc_gateway')throw Error('Select a physical Sentry host.');
   }else if(operation==='repair_controller_ssh'){
    if(!sentrySetup||state||!operator||target.kind!=='remote'||target.guest)throw Error('Select the previously staged Sentry and its existing administrative account.');
    const {release_id,manifest_sha256}=installParameters(form);
    parameters={operator,release_id,manifest_sha256};
   }else if(operation==='gateway_start_not_applied'){
    if(target.kind!=='remote'||target.guest||state?.installed_role!=='rpc_gateway')throw Error('Inspect the installed RPC gateway before checking its original start.');
   }else if(Object.hasOwn(RPC_ACTIONS,operation)){
    if(!state?.operations?.some(row=>row.operation===operation
     &&(row.available===true||state.engineeringContinuation===true&&row.engineeringContinuation===true)))throw Error('Inspect the selected role with the updated master before continuing.');
    parameters=parameterOverride??{};
   }else if(operation.startsWith('gateway_target_')||operation==='gateway_install'||operation==='gateway_install_preflight'||operation==='gateway_install_status'){
    if(!gatewayTargetCapability(state,operation))throw Error('Inspect a current master with the qualified gateway target capability first.');
    parameters=parameterOverride??{};
   }else if(operation.startsWith('gateway_admission_')){
    if(!gatewayCapability(state,operation))throw Error('Inspect a current master with the qualified gateway admission capability first.');
    parameters=parameterOverride??{};
   }else if(operation.startsWith('r1_identity_')){
    if(!['r1_identity_preview','r1_identity_generate','r1_identity_status'].includes(operation))throw Error('Choose a supported validator identity action.');
    if(operation==='r1_identity_status'){
     parameters=r1ManagedKeyStatusRequest(parameterOverride?.slot_ref,parameterOverride?.original_request_sha256).parameters;
    }else{
     if(state?.installed_role!=='validator')throw Error('Inspect the installed user validator before reviewing its identity request.');
     parameters=r1ManagedKeyCreationRequest(parameterOverride).parameters;
     if(operation==='r1_identity_generate'){
      const prior=results.r1_identity_preview;
      if(!prior||JSON.stringify(prior.parameters)!==JSON.stringify(parameters))throw Error('Review this exact identity request before creating its key.');
     }
    }
   }else if(operation!=='target'){
    const gate=gateFor(operation);if(!gate.available)throw Error(gate.blocker);
    parameters=operation==='boot_policy'?bootPolicyParameters(parameterOverride,target):gate.parameters;
   }
  }catch(failure){setError(failure.message);return;}
  locked.current=true;setPending(operation);setError('');setLatest(null);
  setResults(previous=>{if(operation==='target')return {};const next={...previous};delete next[operation];if(MUTATIONS.has(operation)){delete next.health;delete next.diagnostics;delete next.vpn_status;if(operation==='uninstall')return {};}return next;});
  if(operation==='target'||MUTATIONS.has(operation)||PREFLIGHTS.has(operation)){setReview(null);setConfirmation('');}
  if(operation==='target'||operation==='identity_preflight'||MUTATIONS.has(operation))setIdentityReview(null);
  if(operation==='formation_status'||operation==='formation_prepare'){setFormationRecord(null);setBindingReview(null);}
  if(operation==='formation_preflight'||operation==='formation_prepare')setFormationReview(null);
  if(operation==='genesis_stage'||operation==='genesis_binding_preflight'||operation==='genesis_bind')setBindingReview(null);
  if(operation==='target'||MUTATIONS.has(operation))setState(null);
  try{
   const raw=operation==='legacy_gateway_plan'?await nodeNetworkLegacyGatewayPlan(target,operator):operation==='network_formation_prepare'?await prepareNodeNetworkGenesis(target,formationRecord.formation_sha256):operation==='authorization_stage'?await stageNodeNetworkAuthorization(target,operator,networkProfile,repairGatewayController):operation==='bootstrap'?await nodeNetworkBootstrap(target,operator,parameters,networkProfile):operation==='genesis_stage_existing'?await stageNodeNetworkSignedGenesis(target,`network:${form.chain_id}:${form.network_id}`):operation==='genesis_stage'?await stageNodeNetworkSignedGenesis(target,formationRecord.address):await nodeNetworkController(target,operation,parameters);
   if(!isCurrent(scope))return;
   if((operation==='sentry_access'||operation==='repair_controller_ssh')&&raw===null)return;
   if((operation==='bootstrap'||operation==='authorization_stage'||operation==='network_formation_prepare')&&raw===null){setError('Native review cancelled. No completed operation was reported.');return;}
   if((operation==='genesis_stage'||operation==='genesis_stage_existing')&&raw===null)return;
   if(operation==='target')setState(checkedTarget(raw,target));
   if(PREFLIGHTS.has(operation)){
    if(!acceptedReview(operation,parameters,raw,target))throw Error('The target did not return an affirmative result for this preflight. No matching review was recorded.');
    setReview({target:targetKey,scope:approvedReviewScope(operation,parameters)});
   }
   if(operation==='bootstrap')bootstrapObservation(raw,parameters);
   const response=operation==='r1_identity_generate'?correlateR1SealedKeyReceipt({version:1,ok:true,result:raw},parameters,results.r1_identity_preview.response.creation_request_sha256):
    operation==='r1_identity_status'?correlateR1ManagedKeyStatus({version:1,ok:true,result:raw},parameters.slot_ref,parameters.original_request_sha256):
    operation==='legacy_gateway_root_retire'?legacyGatewayRemovalView(raw):operation==='legacy_gateway_service_status'||operation==='legacy_gateway_service_stop'?legacyGatewayServiceView(raw,operation==='legacy_gateway_service_stop'):operation==='legacy_peer_retire'||operation==='legacy_peer_retire_status'?legacyPeerRetirementView(raw):operation==='legacy_peer_key_read'?legacyPeerKeyView(raw):operation==='legacy_peer_preflight'?legacyPeerPreflightView(raw):operation==='upgrade_native_preflight'?runtimeProbeView(raw,parameters):operation==='operator_auth_load'?operatorCredentialView(raw):operation==='operator_auth_status'?operatorAuthView(raw):operation==='gateway_install_status'?gatewayInstallStatusView(raw,parameters):operation==='gateway_target_configuration'?gatewayProfileConfiguration(raw,networkProfile):operation.startsWith('gateway_target_')?await gatewayTargetView(raw,operation,parameters):operation==='gateway_install'||operation==='gateway_install_preflight'?gatewayInstallView(raw,operation,parameters):operation.startsWith('gateway_admission_')?gatewayAdmissionView(raw,operation,parameters):operation.startsWith('network_formation_')?networkFormationView(raw,operation==='network_formation_sign'?networkReview:null):operation==='authorization_stage'||operation==='authorization_status'?authorizationView(raw):operation==='diagnostics'?diagnosticsView(raw):operation==='boot_policy'?bootPolicyView(raw,parameters):operation==='boot_policy_status'?bootPolicyStatusView(raw):operation==='vpn_resume'?vpnResumeView(raw):operation==='vpn_resume_status'?vpnResumeStatusView(raw):operation==='vpn_stop_status'?vpnStopStatusView(raw):operation==='vpn_stop'?vpnStopView(raw):operation==='vpn_diagnostics'?vpnDiagnosticsView(raw):(operation==='vpn_status'||operation==='vpn_enroll')?vpnView(raw):
    operation==='identity_status'?identityStatusView(raw):
    operation==='identity_preflight'||operation==='identity_generate'?identityView(raw,operation==='identity_generate'):
    operation==='formation_preflight'?formationView(raw):
    operation==='formation_prepare'?formationView(raw,true):
    operation==='formation_status'?formationStatusView(raw):
    operation==='genesis_stage_existing'?existingGenesisStageView(raw,form):operation==='genesis_stage'?genesisStageView(raw,formationRecord):
    operation==='genesis_binding_preflight'||operation==='genesis_bind'?genesisBindingView(raw,formationRecord,parameters.genesis_sha256??null):raw;
   const evidence=operation==='health'?targetHealthObservation(raw):operation==='inventory'?targetInventoryObservation(raw):operation==='vpn_status'?vpnStatusObservation(raw):operation==='register'?nodeServiceRegistrationObservation(raw):operation==='identity_generate'?identityGenerationObservation(raw,{networkId:identityReview?.network_id,chainId:identityReview?.chain_id,genesisSha256:identityReview?.genesis_sha256}):['identity_status','formation_status'].includes(operation)?custodyStatusObservation(operation,raw):['genesis_binding_preflight','genesis_bind'].includes(operation)?{title:'Staged Genesis binding',networkId:response.network_id,chainId:response.chain_id,validatorAddress:response.address,genesisSha256:response.genesis_sha256,bound:response.bound,stageReceiptVerified:typeof raw.stage_request_sha256==='string'&&/^[0-9a-f]{64}$/.test(raw.stage_request_sha256)}:['identity_preflight','formation_preflight','genesis_stage_preflight'].includes(operation)?identityPreflightObservation(operation,raw):operation==='recovery_preflight'?recoveryPreflightObservation(raw):null;
   if(operation.startsWith('network_formation_'))setNetworkReview({target:targetKey,...response});
   if(operation==='identity_preflight')setIdentityReview({target:targetKey,...response});
   if(operation==='formation_preflight')setFormationReview({target:targetKey,...response});
   if(operation==='formation_prepare'||operation==='formation_status'){
    if(operation==='formation_prepare'&&(!formationReview||response.formation_sha256!==parameters.formation_sha256||response.network_id!==formationReview.network_id||response.chain_id!==formationReview.chain_id||response.formation_id!==formationReview.formation_id))throw Error('The prepared identity did not match the reviewed formation.');
    setFormationRecord(response);
   }
   if(operation==='genesis_binding_preflight'||operation==='genesis_bind')setBindingReview({target:targetKey,...response});

   const record={operation,parameters,response,evidence,receivedAt:Date.now()};
   setResults(previous=>{const next={...previous,[operation]:record};if(operation==='vpn_stop'||operation==='vpn_resume'){delete next.vpn_status;delete next.vpn_diagnostics;}if(operation==='boot_policy')delete next.boot_policy_status;return next;});setLatest(record);return record;
  }catch(failure){if(isCurrent(scope))setError(`${String(failure?.message||failure)}${MUTATIONS.has(operation)?' Inspect the target to reconcile its state before repeating this operation.':''}`);}
  finally{if(isCurrent(scope)){locked.current=false;setPending(null);}}
 }
 async function nativeVpn(operation){
  const scope=scopeContext.current;
  if(!permitted||locked.current)return;
  locked.current=true;setPending(`vpn_${operation}`);setError('');
  setResults(previous=>invalidateVpnMutationObservations(previous,operation));
  try{const value=await nodeNetworkVpn(target,operation);if(!isCurrent(scope)||value===null)return;
   if(operation==='inspect'){if(value.schema!=='nodenetwork-vpn-bound-peer-observation-v1'||value.mutation_performed!==false)throw Error('Original provider observation was not verified.');setLatest({operation:'vpn_provider_inspect',parameters:{},response:value,receivedAt:Date.now()});}
   else if(operation==='renew_inspect'||operation==='renew_cancel_unused'){const response=vpnRenewalRecoveryView(value,operation);setLatest({operation:`vpn_${operation}`,parameters:{},response,receivedAt:Date.now()});}
   else if(operation==='retire'){if(value.retired!==true||value.absence_verified!==true)throw Error('Provider retirement was not verified.');setLatest({operation:'vpn_retire',parameters:{},response:value,receivedAt:Date.now()});}
   else if(operation==='revoke'){if(value.setup_key_absent!==true)throw Error('Provider did not verify setup-key absence.');setLatest({operation:'vpn_revoke',parameters:{},response:{setup_key_absent:true},receivedAt:Date.now()});}
   else if(operation==='cancel_unused'){const response=unusedVpnCancellationView(value);setLatest({operation:'vpn_cancel_unused',parameters:{},response,receivedAt:Date.now()});}
   else{const response=vpnView(value),evidence=vpnStatusObservation(value);setResults(old=>({...old,vpn_status:{operation:'vpn_status',response,evidence,receivedAt:Date.now()}}));setLatest({operation:`vpn_${operation}`,parameters:{},response,receivedAt:Date.now()});}
   setState(null);
  }catch(failure){if(isCurrent(scope))setError(String(failure?.message||failure));}
  finally{if(isCurrent(scope)){locked.current=false;setPending(null);}}
 }
 async function identityProof(operation){
  const scope=scopeContext.current;
  if(!permitted||locked.current||state?.installed_role!=='validator')return null;
  if(!['r1_identity_prove','r1_identity_rebind','r1_identity_proof_result','r1_identity_rebind_result'].includes(operation)||!targetScopeCurrent())return null;
  locked.current=true;setPending(operation);setError('');
  try{
   const original=await nodeNetworkIdentityProofFile(target,operation);
   if(!isCurrent(scope)||original===null)return null;
   setLatest({operation,parameters:{},response:original,receivedAt:Date.now()});
   if(!operation.endsWith('_result')){setState(null);setReview(null);setIdentityReview(null);setBindingReview(null);}
   return original;
  }catch(failure){if(isCurrent(scope))setError(String(failure?.message||failure));return null;}
  finally{if(isCurrent(scope)){locked.current=false;setPending(null);}}
 }
 async function observeUpgrade(complete=false){
  const scope=scopeContext.current;if(!permitted||locked.current||!state)return;
  locked.current=true;setPending('upgrade_observation');setError('');
  try{const response=await nodeNetworkObserveUpgrade(target,{release_id:form.release_id,manifest_sha256:form.manifest_sha256},complete);if(isCurrent(scope)&&response)setLatest({operation:'upgrade_observation',parameters:{},response,receivedAt:Date.now()});}
  catch(failure){if(isCurrent(scope))setError(String(failure?.message||failure));}
  finally{if(isCurrent(scope)){locked.current=false;setPending(null);}}
 }
 async function reconcileContinuation(){
  const scope=scopeContext.current;
  if(!permitted||locked.current||!state)return;
  locked.current=true;setPending('continuation_not_applied');setError('');
  try{const response=await nodeNetworkReconcileContinuation(target);if(!isCurrent(scope)||response===null)return;
   setState(null);setResults({});setReview(null);setIdentityReview(null);setFormationReview(null);setBindingReview(null);
   setLatest({operation:'continuation_not_applied',parameters:{},response,receivedAt:Date.now()});
  }catch(failure){if(isCurrent(scope))setError(`${String(failure?.message||failure)} Pending intent remains fenced; no operation was retried.`);}
  finally{if(isCurrent(scope)){locked.current=false;setPending(null);}}
 }
 async function rollbackBare(){
  const scope=scopeContext.current;
  if(!permitted||locked.current||!operator)return;
  locked.current=true;setPending('bare_bootstrap_rollback');setError('');
  try{const value=await rollbackBareNodeBootstrap(target,operator,form.release_id);if(!isCurrent(scope)||value===null)return;setState(null);setLatest({operation:'bare_bootstrap_rollback',parameters:{},response:value,receivedAt:Date.now()});}
  catch(failure){if(isCurrent(scope))setError(`${String(failure?.message||failure)} Do not repeat removal after an uncertain result.`);}
  finally{if(isCurrent(scope)){locked.current=false;setPending(null);}}
 }
 async function stageUpdate(){
  const scope=scopeContext.current;
  if(!permitted||!state||locked.current)return;
  locked.current=true;setPending('update_stage');setError('');setReview(null);
  try{const value=await stageNodeNetworkUpdate(target);if(!isCurrent(scope)||value===null)return;const response=updateStageView(value);const record={operation:'update_stage',parameters:{},response,receivedAt:Date.now()};const adopted={...form,release_id:response.release_id,manifest_sha256:response.manifest_sha256};stagedAdoption.current={fromScope:scope.key,toScope:controllerDraftScope(targetKey,permitted,adopted),record};setForm(current=>controllerDraftScope(targetKey,permitted,current)===scope.key?{...current,release_id:response.release_id,manifest_sha256:response.manifest_sha256}:current);setState(null);setLatest(record);}
  catch(failure){if(isCurrent(scope))setError(`${String(failure?.message||failure)} Read authorization status to reconcile before repeating.`);}
  finally{if(isCurrent(scope)){locked.current=false;setPending(null);}}
 }
 async function exportPublic(kind){
  const scope=scopeContext.current;
  const address=formationRecord?.address;
  const operation=kind==='formation'?'formation_export':'bound_export';
  if(!permitted||!address||locked.current||(kind==='formation'?!gateFor(operation).available:!bindingReview?.bound))return;
  locked.current=true;setPending(operation);setError('');setLatest(null);
  try{
   const response=publicExportView(await exportNodeNetworkPublicArtifact(target,kind,address,kind==='formation'?formationRecord.formation_sha256:bindingReview.genesis_sha256),address);
   if(isCurrent(scope)&&response)setLatest({operation,parameters:{},response,receivedAt:Date.now()});
  }catch(failure){if(isCurrent(scope))setError(String(failure?.message||failure));}
  finally{if(isCurrent(scope)){locked.current=false;setPending(null);}}
 }
 async function exportNetwork(){
  const scope=scopeContext.current;
  if(!permitted||locked.current||!networkReview?.signed||networkReview.target!==targetKey)return;
  locked.current=true;setPending('network_formation_export');setError('');
  try{const response=await exportNodeNetworkGenesis(target,networkReview.review_sha256);if(isCurrent(scope)&&response)setLatest({operation:'network_formation_export',parameters:{},response,receivedAt:Date.now()});}
  catch(failure){if(isCurrent(scope))setError(String(failure?.message||failure));}finally{if(isCurrent(scope)){locked.current=false;setPending(null);}}
 }
 function action(operation){
  const gate=gateFor(operation);
  return <div className="native-controller-action" key={operation}><button type="button" disabled={!!pending||!gate.available} onClick={()=>perform(operation)}>{labelFor(operation)}</button>{!gate.available&&<small>{gate.blocker}</small>}</div>;
 }
 function rpcFile(operation){
  const available=state?.operations?.some(row=>row.operation===operation&&(row.available===true||state.engineeringContinuation===true&&row.engineeringContinuation===true));
  if(!available)return null;
  return <label key={operation}>{labelFor(operation)}<input type="file" accept=".json,application/json"
   disabled={!permitted||!!pending} onChange={async event=>{
    const scope=scopeContext.current;
    const file=event.target.files?.[0];event.target.value='';
    if(!file)return;
    try{
     if(file.size>768*1024)throw Error('The public RPC request exceeds its size limit.');
     const request=JSON.parse(await file.text());
     if(!request||typeof request!=='object'||Array.isArray(request))throw Error('Select an exact public RPC request.');
     if(isCurrent(scope))await perform(operation,request);
    }catch(failure){if(isCurrent(scope))setError(failure.message);}
   }}/></label>;
 }
 const field=(key,label)=><label key={key}>{label}<input value={form[key]} maxLength={128} autoComplete="off" autoCapitalize="none" autoCorrect="off" spellCheck={false} disabled={!!pending} onChange={event=>setForm({...form,[key]:event.target.value})}/></label>;
 const sample=results.diagnostics?.response;
 const setup=['install_preflight','install'];
 const gatewaySetup=tab==='RPC gateway';
 const sentrySetup=sentryRecoveryEnabled&&tab==='Sentry setup';
 const canRepairGatewayController=gatewaySetup&&!state&&target.kind==='remote'&&!target.guest
  &&networkProfile?.role==='rpc_gateway'&&error.startsWith('Controller connection failed.');
 const vpn=results.vpn_status?.response;
 const exportRegistration=gateFor('formation_export');
 const newest=operations=>operations.map(op=>results[op]).filter(Boolean).sort((a,b)=>b.receivedAt-a.receivedAt)[0];
 const custody=newest(['identity_status','formation_status','identity_generate']);
 const preparation=newest(['identity_preflight','formation_preflight','genesis_binding_preflight','genesis_bind','genesis_stage_preflight']);
 if (!sentryRecoveryEnabled && (!isPublicProvisioningProfile(networkProfile) || ['rpc_gateway','sentry'].includes(state?.installed_role) || ['RPC gateway','Sentry setup'].includes(tab))) return <RetainedInfrastructureNotice/>;
 return <div className="native-controller">
  <Card title="Selected target" action={<button type="button" disabled={!permitted||!!pending} onClick={()=>perform('target')}>{LABELS.target}</button>}>
   <p>{target.kind==='local'?'This machine':`${target.host}:${target.port||22}`} · {target.root}</p>
   {target.kind==='remote'&&!target.guest&&<button type="button" disabled={!permitted||!!pending} onClick={()=>perform('operator_auth_status')}>Read local operator authentication</button>}
   {results.operator_auth_status&&<p>{operatorAuthMessage(results.operator_auth_status.response)}</p>}
   {operatorCredentialSupported&&target.kind==='remote'&&!target.guest&&<button type="button" disabled={!permitted||!!pending} onClick={()=>perform('operator_auth_load')}>Load selected existing SSH credential</button>}
   {results.operator_auth_load&&<p>{operatorCredentialMessage(results.operator_auth_load.response)}</p>}
   {state?<Detail data={{platform:state.platform,architecture:state.architecture,installed:state.installed,controllerVersion:state.controllerVersion,communityEnrollment:state.communityEnrollment}}/>:<p>{permitted?'Inspect the enrolled controller to see which operations are available.':'Allow NodeNetwork inspection in Security & permissions.'}</p>}
  </Card>
  {sentryRecoveryEnabled&&isLegacySentryTarget(target)&&!state?.installed&&<Card title="Legacy Sentry conversion"><p>Inspect this host’s Chain 1266 relay, then review its exact installation and VPN access.</p>{Object.entries(LEGACY_SENTRY_ACTIONS).map(([operation,label])=><button type="button" key={operation} disabled={!permitted||!!pending} onClick={()=>perform(operation)}>{label}</button>)}<button type="button" disabled={!permitted||!!pending} onClick={()=>perform('sentry_access')}>{labelFor('sentry_access')}</button></Card>}
  {(tab==='Validator setup'||gatewaySetup||sentrySetup)&&<div className="native-grid">
   <Card title="Enroll a clean host or resume an enrolled host">
    <p>Inspect an existing controller first. For a clean host, native review verifies the selected package, SSH host key and public operator key. Enrollment stages the release; it does not grant installation, consensus membership or activation.</p>
    {master&&<button type="button" disabled={!!pending} onClick={()=>setForm({...form,release_id:master.release,manifest_sha256:master.manifestSha256})}>Copy inspected release reference into draft</button>}
    <label>Existing administrative account<input value={operator} maxLength={32} autoComplete="off" autoCapitalize="none" autoCorrect="off" spellCheck={false} disabled={!!pending} onChange={event=>setOperator(event.target.value)}/></label>
    <button type="button" disabled={!permitted||!!pending||!!state||!operator||(target.kind==='local'&&!localSupported)} onClick={()=>perform('bootstrap')}>{LABELS.bootstrap}</button>
    {gatewaySetup&&legacyGatewayPlanTarget(target,'root')&&<><button type="button" disabled={!permitted||!!pending||!legacyGatewayPlanTarget(target,operator)} onClick={()=>perform('legacy_gateway_plan')}>{LABELS.legacy_gateway_plan}</button><button type="button" disabled={!permitted||!!pending||!legacyGatewayPlanTarget(target,operator)} onClick={()=>perform('legacy_peer_preflight')}>{LABELS.legacy_peer_preflight}</button><button type="button" disabled={!permitted||!!pending||!legacyGatewayPlanTarget(target,operator)} onClick={()=>perform('legacy_peer_key_read')}>{LABELS.legacy_peer_key_read}</button><button type="button" disabled={!permitted||!!pending||!legacyGatewayPlanTarget(target,operator)} onClick={()=>perform('legacy_peer_retire')}>{LABELS.legacy_peer_retire}</button><button type="button" disabled={!permitted||!!pending||!legacyGatewayPlanTarget(target,operator)} onClick={()=>perform('legacy_peer_retire_status')}>{LABELS.legacy_peer_retire_status}</button><p>Review obsolete Canary 49028 and its exact VPN peer. Use the retirement check to reconcile an interrupted provider response.</p></>}
    {gatewaySetup&&legacyGatewayPlanTarget(target,operator)&&<>
     <button type="button" disabled={!permitted||!!pending} onClick={()=>perform('legacy_gateway_service_status')}>{LABELS.legacy_gateway_service_status}</button>
     <button type="button" disabled={!permitted||!!pending} onClick={()=>perform('legacy_gateway_service_stop')}>{LABELS.legacy_gateway_service_stop}</button>
     <button type="button" disabled={!permitted||!!pending} onClick={()=>perform('legacy_gateway_root_retire')}>{LABELS.legacy_gateway_root_retire}</button>
     <button type="button" disabled={!permitted||!!pending} onClick={()=>perform('chain1266_relocate')}>Review Chain 1266 custody and history relocation</button>
     <button type="button" disabled={!permitted||!!pending} onClick={()=>perform('chain1266_relocation_status')}>Verify relocated Chain 1266 files</button>
     <button type="button" disabled={!permitted||!!pending} onClick={()=>perform('chain1266_relocate_records')}>Review Chain 1266 logs and release files</button>
     <button type="button" disabled={!permitted||!!pending} onClick={()=>perform('chain1266_relocation_records_status')}>Verify relocated Chain 1266 records</button>
     <button type="button" disabled={!permitted||!!pending} onClick={()=>perform('chain1266_retire')}>{LABELS.chain1266_retire}</button>
     <button type="button" disabled={!permitted||!!pending} onClick={()=>perform('chain1266_retirement_status')}>{LABELS.chain1266_retirement_status}</button>
    </>}
    <p>For an independently approved isolated engineering target only: review removal of a completed bare bootstrap before retrying setup with a corrected master. A separately compiled original authorization may be removed only while its initial formation grants remain entirely unused. Installed software, custody, VPN, consumed grants, continuations or runtime state make this operation refuse.</p>
    <button type="button" disabled={!permitted||!!pending||!operator||!form.release_id} onClick={rollbackBare}>Review exact bare bootstrap removal</button>
    {sentrySetup&&!state&&error.includes('Controller connection failed')&&<button type="button" disabled={!permitted||!!pending||!operator||!form.release_id} onClick={()=>perform('repair_controller_ssh')}>{RPC_ACTIONS.repair_controller_ssh}</button>}
   </Card>
   {(!testnetFormation||state?.installed)&&<details open={!testnetFormation}>
   <summary>Historical engineering authorization</summary>
   <Card title="Review exact engineering authorization">
    <p>The isolated native build independently pins up to eight exact initial host authorization documents. Select the matching document and fixed-name inputs through native review. Later native-confirmed operations can use short-lived one-request continuations bound to that same target, master and formation. This does not approve production, membership or stake.</p>
    <button type="button" disabled={!permitted||!!pending||!state||!operator} onClick={()=>perform('authorization_stage')}>{LABELS.authorization_stage}</button>
    {canRepairGatewayController&&<button type="button" disabled={!permitted||!!pending||!operator} onClick={()=>perform('authorization_stage',{recoverGatewayController:true})}>Recover installed gateway controller</button>}
    {action('authorization_status')}
    <button type="button" disabled={!permitted||!!pending||!state} onClick={reconcileContinuation}>Verify pending continuation not applied</button>
    <p>This read-only native review releases only an exact unapplied local continuation. It never reports operation success or retries a mutation. Inspect again before a separate next action.</p>
    <p>After an interrupted result, read the target authorization receipt. No grant is recreated and no operation is replayed. A different initial host authorization requires a separately reviewed native build pin. A confirmed continuation never regenerates custody or replays an uncertain operation.</p>
   </Card></details>}
  </div>}
  {tab==='Validator setup'&&<div className="native-grid">
   {testnetFormation&&state?.installed_role==='validator'&&<details>
    <summary>Review historical managed custody</summary>
    <R1ValidatorIdentity key={scopeKey} busy={!!pending} permitted={permitted}
     installed={true} onRun={perform} onProof={identityProof}/>
   </details>}
   <Card title="Install the approved validator software">
    <p>Inspect the target after each change. Software installation does not commission a validator or start consensus.</p>
    {setup.map(action)}
   </Card>
   <Card title="Join an existing network">
    <p>Review the selected network’s signed Genesis. Generate the validator identity with standalone APQE and review its public file in Prepare a validator.</p>
    {action('genesis_stage_existing')}
    {identityReview&&<Detail data={{network:identityReview.network_id,chainId:identityReview.chain_id,verifiedGenesisSha256:identityReview.genesis_sha256}}/>}
   </Card>
   {(!testnetFormation||formationRecord?.pending)&&<Card title="Saved formation registration">
    <p>Use the original request to check an existing formation registration or export its public record.</p>

    {formationReview&&<Detail data={{network:formationReview.network_id,chainId:formationReview.chain_id,formationId:formationReview.formation_id,reviewedFormationSha256:formationReview.formation_sha256}}/>}
    <p role="status">{formationRecord?.pending===true?'Original formation registration verified · Public record ready to export':formationRecord?.pending===false?'No prepared identity on this target':'Formation status not verified'}</p>
    {formationRecord?.pending&&<Detail data={{address:formationRecord.address,formationId:formationRecord.formation_id}}/>}
    <button type="button" disabled={!!pending||!exportRegistration.available} onClick={()=>exportPublic('formation')}>{LABELS.formation_export}</button>
    <p>After an interrupted response, read the original formation status to reconcile the request.</p>
   </Card>}
   <ConsensusObservation target={target} disabled={!permitted||!state||!!pending}/>
   <TreasurySend target={target} disabled={!permitted||!state||!!pending}/>
   <WalletRelease target={target} permitted={permitted&&!!state&&!pending&&targetScopeCurrent()}/>
   <GovernedActivation target={target} permitted={permitted&&!!state&&!pending&&targetScopeCurrent()}/>
   {state?.operations?.some(row=>row.operation==='membership_retirement_prepare_review')&&<GovernedMembership target={target} permitted={permitted&&!!state&&!pending&&targetScopeCurrent()}/>}
   <TreasuryFormation target={target} disabled={!permitted||!state||!!pending} onMutation={()=>setState(null)}/>
   <Card title={testnetFormation?'Testnet Genesis and Formation':'Create fresh engineering Genesis from five prepared validators'}>
    {testnetFormation
     ? <p>Fresh Testnet Genesis consumes the five existing APQE validator public identities through authenticated Formation and CRR. The original Formation status and signed public export remain available for review.</p>
     : <p>On the selected formation coordinator, choose recipe.json and registration-1.json through registration-5.json in one public input folder. The native master verifies each APQE possession proof and exact formation membership. New encrypted authority custody remains inside this managed root.</p>}
    {action('network_formation_status')}{!testnetFormation&&action('network_formation_prepare')}
    {networkReview?.pending&&<Detail data={networkReview}/>}
    {!testnetFormation&&<><p>Preparation is unsigned. Signing requires a separate native review and exact host authorization; it does not authorize production, prove stake or start any validator.</p>
    {action('network_formation_sign')}</>}
    <button type="button" disabled={!!pending||!permitted||!networkReview?.signed||networkReview.target!==targetKey} onClick={exportNetwork}>{LABELS.network_formation_export}</button>
    <p>Export only the verified signed public files, then independently review their exact hashes for Stage B on each validator. After an interrupted operation, read network formation status; do not regenerate custody or repeat signing.</p>
   </Card>
   {(!testnetFormation||formationRecord?.pending)&&<Card title="Stage B · Verify signed Genesis and bind custody">
    <p>For a freshly created engineering network, Portal re-verifies the original approved formation coordinator and its exact saved signed public export. Otherwise, select the independently signed Genesis, authority manifest and public key folder. Portal checks the target’s pinned hashes before sending the files. Verify the staged result before binding custody.</p>
    {action('genesis_stage')}
    {bindingReview&&<Detail data={{network:bindingReview.network_id,chainId:bindingReview.chain_id,address:bindingReview.address,verifiedGenesisSha256:bindingReview.genesis_sha256}}/>}
    <p role="status">{bindingReview?.bound===true?'Existing custody bound to the verified Genesis':bindingReview?'Genesis and signed membership verified · Custody not yet bound':'Genesis authorization pending verification'}</p>
    {action('genesis_bind')}
    <button type="button" disabled={!!pending||!permitted||!bindingReview?.bound} onClick={()=>exportPublic('bound')}>{LABELS.bound_export}</button>
    <p>Bound public enrollment can be used by the independent transport registry signer. No private key is exported. Signed membership does not prove the required 50,000 SNRG stake, runtime admission or participation.</p>
   </Card>}
   <Card title="4. Connect VPN, commission and verify runtime">
  {!target.guest&&<GuestHosts invokeConfigureGuest={nodeNetworkConfigureGuest} onSelectGuest={async(host,id)=>{const selected=await nodeNetworkSelectGuest(host,id);if(selected&&onSelectTarget)onSelectTarget(selected);return selected;}} target={target} disabled={!permitted||!state||!!pending} invokeGuest={nodeNetworkGuest} onMutation={()=>setState(null)}/>}
   {target.guest&&<Card title="Managed guest target"><Detail data={{physicalHost:target.host,guest:target.guest.guest_id,creationRequest:target.guest.create_request_sha256}}/><p>SSH is routed through the authenticated hosting machine. Guest administration uses its approved synergy account.</p><button type="button" disabled={!!pending} onClick={()=>{const physical={...target};delete physical.guest;onSelectTarget?.(physical);}}>Return to hosting machine</button></Card>}
     <FleetReadiness target={target} disabled={!permitted||!state||!!pending} onMutation={()=>setState(null)}/>
     <TransportFormation target={target} disabled={!permitted||!state||!!pending} onMutation={()=>setState(null)}/>
    <p>{vpn?.connected&&vpn?.server_bound?'VPN connected and server binding observed':vpn?'VPN enrollment or connection pending':'VPN status not verified'}</p>
    {['register','vpn_stop','vpn_resume','vpn_stop_status','vpn_resume_status','vpn_diagnostics','commission','start','health'].map(action)}
    {['enroll','reconcile','revoke','cancel_unused','retire'].map(op=><button key={op} type="button" disabled={!permitted||!!pending} onClick={()=>nativeVpn(op)}>{op==='enroll'?'Authorize provider and enroll VPN once':op==='reconcile'?'Reconcile and verify original VPN enrollment':op==='retire'?'Retire exact VPN peer for removal':op==='cancel_unused'?'Verify and cancel unused VPN attempt':'Cancel exact provider setup key'}</button>)}
    <p>An unused attempt can be cancelled only after the provider and target verify that it never enrolled. Cancellation does not enroll the node. A new attempt requires a separate native confirmation.</p>
    <p>{results.commission?.response?.commissioned===true?'Commissioning confirmed by the target.':'Validator commissioning not verified.'} A start response does not establish running, admitted, participating, synchronized or healthy status. Verify runtime evidence independently.</p>
   </Card>
  </div>}
  {tab==='Management'&&<Card title="Node lifecycle and diagnostics">
   <button type="button" disabled={!permitted||!!pending||!state} onClick={reconcileContinuation}>Verify pending continuation not applied</button>
   {['authorization_status','health','vpn_stop','vpn_resume','vpn_stop_status','vpn_resume_status','vpn_diagnostics','diagnostics','inventory','start','stop','restart','recovery_preflight'].map(action)}
   <button type="button" disabled={!permitted||!!pending} onClick={()=>nativeVpn('inspect')}>Read original provider peer</button>
   {state?.operations?.some(row=>row.operation==='vpn_reauthorize_preflight')&&<><button type="button" disabled={!permitted||!!pending} onClick={()=>nativeVpn('renew')}>Restore existing VPN authorization</button><button type="button" disabled={!permitted||!!pending} onClick={()=>nativeVpn('renew_status')}>Reconcile existing VPN authorization refresh</button><button type="button" disabled={!permitted||!!pending} onClick={()=>nativeVpn('renew_inspect')}>Read unused VPN refresh status</button><button type="button" disabled={!permitted||!!pending} onClick={()=>nativeVpn('renew_cancel_unused')}>Review and cancel unused VPN refresh key</button></>}
   <p>Use health to verify the result after a start or restart. Recovery remains a separately qualified operation. This workspace does not offer arbitrary shell or checkpoint access.</p>
  </Card>}
  {gatewaySetup&&<ControlRestoration key={`gateway-control:${scopeKey}`} target={target} disabled={!permitted||!!pending}/>}
  {gatewaySetup&&<GatewayTarget key={`gateway-target:${scopeKey}`} state={state} form={form} networkProfile={networkProfile} disabled={!permitted||!!pending} pending={pending} results={results} perform={perform}/>}
  {sentrySetup&&state&&<Card title="Sentry provisioning">
   {!state.installed ? ['sentry_install_preflight','sentry_install'].map(operation=><button
    key={operation} type="button" disabled={!permitted||!!pending||!state.operations?.some(row=>row.operation===operation&&row.available===true)}
    onClick={()=>{try{perform(operation,installParameters(form));}catch(failure){setError(failure.message);}}}>{labelFor(operation)}</button>)
    : state.installed_role==='sentry'&&<>
     {['register','vpn_status','health','start','stop','restart'].map(action)}
     <button type="button" disabled={!permitted||!!pending} onClick={()=>nativeVpn('enroll')}>Enroll Sentry on the validator VPN</button>
     <button type="button" disabled={!permitted||!!pending} onClick={()=>nativeVpn('reconcile')}>Verify or reconcile Sentry enrollment</button>
     <button type="button" disabled={!permitted||!!pending} onClick={()=>perform('sentry_status')}>{labelFor('sentry_status')}</button>
     {rpcFile('sentry_commission')}
    </>}
  </Card>}
  {sentryRecoveryEnabled&&gatewaySetup&&<GatewayAdmission key={`gateway-admission:${scopeKey}`} state={state} disabled={!permitted||!!pending} pending={pending} results={results} perform={perform}/>}
  {gatewaySetup&&state?.installed_role==='rpc_gateway'&&<Card title="Gateway services">
   <p>RPC gateways use authenticated public Sentry upstreams. Stop and retire any legacy validator VPN enrollment.</p>
   {action('health')}
   <button type="button" disabled={!permitted||!!pending} onClick={()=>perform('gateway_start_not_applied')}>
    {labelFor('gateway_start_not_applied')}
   </button>
   {['gateway_route_update','gateway_route_status'].map(rpcFile)}
   {results.gateway_target_configuration?.response?.installed===true ? <>
    {['register','start','stop','restart','vpn_stop','vpn_stop_status'].map(action)}
    <button type="button" disabled={!permitted||!!pending} onClick={()=>nativeVpn('retire')}>Retire legacy gateway VPN peer</button>
    <button type="button" disabled={!permitted||!!pending} onClick={()=>nativeVpn('cancel_unused')}>Verify and cancel unused gateway setup key</button>
   </> : <p>Read the installed gateway’s network profile before changing its services.</p>}
  </Card>}
  {tab==='Management'&&state?.installed_role==='validator'&&state.operations?.some(row=>row.operation==='validator_ingress_preflight')&&<Card title="Private RPC ingress">
   {['validator_ingress_update','validator_ingress_status','validator_ingress_start','validator_ingress_stop'].map(rpcFile)}
  </Card>}
  {tab==='Management'&&<CurrentFleetConsensus disabled={!permitted||!!pending}/>}
  {(tab==='Management'||(gatewaySetup&&gatewayBoot))&&state?.operations?.some(row=>row.operation==='boot_policy_status'&&row.kind==='read')&&<Card title="Service boot policy">
   <p>Choose which managed services start after a reboot.</p>
   {action('boot_policy_status')}
   {results.boot_policy_status?<Detail data={{[gatewayBoot?'relayBootEnabled':'validatorBootEnabled']:results.boot_policy_status.response.node_enabled,vpnBootEnabled:results.boot_policy_status.response.vpn_enabled,exactAuditedChangeObserved:results.boot_policy_status.response.applied}}/>:<p>Read the boot policy to verify the current settings.</p>}
   {['node','vpn'].map(service=><div className="button-row" key={service}>
    {!target.guest&&(!gatewayBoot||service==='node'&&networkProfile?.gateway?.sentry_endpoints?.length>0)&&<button type="button" disabled={!!pending||!gateFor('boot_policy').available} onClick={()=>perform('boot_policy',{service,enabled:true})}>Enable {service==='node'?bootRuntime:'VPN'} at boot</button>}
    <button type="button" disabled={!!pending||!gateFor('boot_policy').available} onClick={()=>perform('boot_policy',{service,enabled:false})}>Disable {service==='node'?bootRuntime:'VPN'} at boot</button>
   </div>)}
   <p>After a lost reply, read boot policy status to reconcile the original exact request before another change.</p>
  </Card>}
  {tab==='Validator setup'&&<IdentityPreflight actions={<>{['identity_preflight','formation_preflight','genesis_binding_preflight'].map(action)}</>}
   bindingAcknowledged={preparation?.operation==='genesis_bind'} observation={preparation?.evidence} receipt={preparation&&<ControllerReceipt receivedAt={preparation.receivedAt}/>}
   permitted={permitted} busy={!!pending} canReviewFiles={()=>permitted&&targetScopeCurrent()}/>}
  {['Validator setup','Management'].includes(tab)&&<CustodyStatus actions={<>{['identity_status','formation_status'].map(action)}</>}
   prepared={custody?.operation==='identity_generate'} observation={custody?.evidence} receipt={custody&&<ControllerReceipt receivedAt={custody.receivedAt}/>}/>}
  {tab==='Management'&&results.recovery_preflight?.evidence&&<Card title="Recovery readiness"><section aria-label="Recovery preflight evidence">
   <ControllerReceipt receivedAt={results.recovery_preflight.receivedAt}/><p>Checkpoint import is not qualified. The controller reported no change to certified state.</p>
  </section></Card>}
  {['Validator setup','Management','RPC gateway','Sentry setup'].includes(tab)&&<VpnStatus action={action('vpn_status')}
   observation={results.vpn_status?.evidence}
   receipt={results.vpn_status&&<ControllerReceipt receivedAt={results.vpn_status.receivedAt}/>}
   onOpenDiagnostics={onOpenDiagnostics}/>}
  {['Validator setup','Management','RPC gateway','Sentry setup'].includes(tab)&&results.register?.evidence&&<Card title="Reported contained service registration">
   <ControllerReceipt receivedAt={results.register.receivedAt}/>
   <ul>{results.register.evidence.services.map(service=><li key={service}>{{node:'Tracked node unit',vpn:'VPN service','canary-rpc-relay':'Canary RPC relay service','rpc-sentry':'Sentry forwarder'}[service]}</li>)}</ul>
   <p>Registration did not start services or enable them at boot. Read target health and VPN status separately.</p>
  </Card>}
  {['Validator setup','Management','RPC gateway','Sentry setup'].includes(tab)&&results.health?.evidence&&<Card title="Reported service health">
   <ControllerReceipt receivedAt={results.health.receivedAt}/>
   {results.health.evidence?.schema==='nodenetwork-gateway-health-v1'?<>
    <Detail data={{role:'RPC gateway',observedAt:results.health.evidence.observed_at_ms,relayState:results.health.evidence.relay.state,relayPid:results.health.evidence.relay.pid,vpnConnected:results.health.evidence.vpn.connected,admissionCustodyVerified:true,configuredListener:'Loopback only'}}/>
    <p>These are relay service and VPN observations. Gateway reachability, validator participation and production qualification have not been established.</p>
   </>:results.health.evidence?.schema==='nodenetwork-sentry-health-v1'?<Detail data={{
    forwarderActive:results.health.evidence.forwarder.active,forwarderPid:results.health.evidence.forwarder.pid,
    commissioned:results.health.evidence.commissioned,vpnConnected:results.health.evidence.vpn.connected,
    vpnServerBound:results.health.evidence.vpn.server_bound,
   }}/>:<><Table columns={[{key:'id',label:'Service'},{key:'state',label:'Lifecycle'},{key:'health',label:'Health'},{key:'readiness',label:'Service readiness'}]}
    rows={results.health.evidence} empty="The controller returned no service observations."/>
   <p>Consensus not observed. This service-health response supplies no authenticated roster, online peer count, quorum or cluster assignment; service readiness does not establish consensus participation.</p></>}
  </Card>}
  {['Management','Installation isolation'].includes(tab)&&results.inventory?.evidence&&<Card title="Node inventory">
   <TargetInventoryEvidence report={{result:results.inventory.evidence,receivedAt:results.inventory.receivedAt}}/>
  </Card>}
  {tab==='Updates'&&<Card title="Controlled master update">
   <p>Stop the validator through Management, then inspect the authenticated target. Native review selects the new master folder and verifies its entire inventory. Only an explicitly confirmed isolated engineering target can adopt new software; production approval remains separate.</p>
   <button type="button" disabled={!permitted||!!pending||!state} onClick={stageUpdate}>{LABELS.update_stage}</button>
   {action('authorization_status')}
   {field('release_id','Approved release ID')}{field('manifest_sha256','Approved manifest SHA-256')}
   <p>The controller verifies the master staged on the target. Review the exact release before applying it. Check target state before starting or retrying an update.</p>
   {state?.operations?.some(row=>row.operation==='upgrade_native_preflight'&&row.kind==='read'&&row.available===true)&&<>{action('upgrade_native_preflight')}<p>Authenticated candidate Linux origin and crypto smoke only. KEM, sessions, consensus and production are not qualified. This read does not approve an upgrade.</p></>}
   {action('upgrade_preflight')}{action('upgrade')}<button type="button" disabled={!permitted||!!pending||!state} onClick={()=>observeUpgrade(false)}>Read exact original upgrade outcome</button><button type="button" disabled={!permitted||!!pending||!state} onClick={()=>observeUpgrade(true)}>Continue exact pending original upgrade</button>
  </Card>}
  {tab==='Installation isolation'&&<Card title="Containment and removal">
   {action('inventory')}{action('uninstall_preflight')}
   <p>Removal destroys node custody, signing-safety records and chain data. Review the exact scope and preserve required material using an approved procedure first.</p>
   <label>Confirm destructive root<input autoComplete="off" autoCapitalize="none" autoCorrect="off" spellCheck={false} value={confirmation} disabled={!!pending} onChange={event=>setConfirmation(event.target.value)} placeholder={target.root}/></label>
   {action('uninstall')}
  </Card>}
  {(tab==='Performance'||tab==='Logs')&&<Card title={tab==='Performance'?'Target resource sample':'Bounded node log summary'} action={action('diagnostics')}>
   {!sample?<p>Read the authenticated controller for a current sample. Missing fields are not measurements.</p>:<>
    <p>Observed {new Date(sample.observedAt).toISOString()}. This is a point-in-time sample.</p>
    {tab==='Performance'?<Detail data={{services:sample.services,storage:sample.storage}}/>:sample.log?<Detail data={sample.log}/>:<p>No log summary was available.</p>}
   </>}
   {tab==='Logs'&&<p>Only aggregate counts from the bounded window are shown. Raw log messages are unavailable.</p>}
  </Card>}
  {pending&&<p role="status">{labelFor(pending)}: waiting for native review or the target controller. Do not repeat the operation.</p>}
  <ErrorMessage error={error}/>
  {latest?.operation==='vpn_cancel_unused'&&<Card title="Unused VPN key cancelled">
   <p role="status">The provider verified the original key was unused and is now absent. Any new enrollment requires a separate review.</p>
   <Detail data={{cancellationSha256:latest.response.cancellation_sha256}}/>
  </Card>}
  {latest?.operation==='legacy_peer_preflight'&&<Card title="Read-only legacy peer prerequisites"><p>Authenticated coordinator API observation received {new Date(latest.receivedAt).toISOString()}. The approved coordinator account and exact peer tuple were observed. Independent provider-side WireGuard key binding remains unavailable. This result authorizes no retirement, enrollment or host change.</p><Detail data={latest.response}/></Card>}
  {latest?.operation==='legacy_peer_key_read'&&<Card title="Verified legacy VPN peer key"><p>The approved VPN coordinator confirmed the WireGuard key for this exact peer. The observation authorizes no retirement, enrollment or host change.</p><Detail data={latest.response}/></Card>}
  {(latest?.operation==='legacy_peer_retire'||latest?.operation==='legacy_peer_retire_status')&&<Card title="Obsolete VPN peer retirement verified"><p>The VPN coordinator confirmed this peer is absent from the authorized account.</p><Detail data={latest.response}/></Card>}
  {latest?.operation==='legacy_gateway_plan'&&<Card title="Read-only obsolete Canary retirement plan"><p>Observed through the pinned administrative transport at {new Date(latest.receivedAt).toISOString()}. This is a point-in-time scope observation; it grants no removal or route-change authority.</p><p>Root entry hashes cover bounded top-level metadata only. They are not full recursive inventory or deletion approval. Only the two obsolete Canary units are candidates. The VPN peer is not proven retired; there is no execution action. Lowercase /opt/synergy is preserved only: its entry hash is not upper-root retirement eligibility or deletion scope. Protected 1266 executable ownership is not qualified by this observation.</p><Detail data={latest.response}/></Card>}
  {latest?.operation==='legacy_gateway_root_retire'&&<Card title="Obsolete Canary root removed">
   <Detail data={{removedRoot:latest.response.removed_root,removedRegistrations:latest.response.removed_units,reviewSha256:latest.response.reviewed_sha256}}/>
  </Card>}
  {(latest?.operation==='legacy_gateway_service_status'||latest?.operation==='legacy_gateway_service_stop')&&<Card title="Obsolete Canary services">
   <p role="status">{latest.response.services_stopped?'Both obsolete services are stopped.':'Obsolete services are still active.'}</p>
   <Detail data={{activeServices:latest.response.active_units,stoppedInThisOperation:latest.response.stopped_units,reviewSha256:latest.response.reviewed_sha256}}/>
  </Card>}
  {(latest?.operation==='chain1266_relocate'||latest?.operation==='chain1266_relocation_status')&&<Card title="Chain 1266 custody and history relocation">
   <p role="status">{latest.response.relocated?'The destination verified all four reviewed files.':'The destination has no completed relocation receipt.'}</p>
   <p>The receipt covers the encrypted identity bundle and the incarnation-4 finality store.</p>
   <Detail data={{files:latest.response.review?.assets,bytes:latest.response.review?.total_bytes,reviewSha256:latest.response.review?.review_sha256}}/>
  </Card>}
  {(latest?.operation==='chain1266_relocate_records'||latest?.operation==='chain1266_relocation_records_status')&&<Card title="Chain 1266 logs and release files">
   <p role="status">{latest.response.relocated?'The destination verified every reviewed log, release and configuration file.':'The destination has no completed records relocation receipt.'}</p>
   <Detail data={{fileCount:latest.response.review?.assets?.length,bytes:latest.response.review?.total_bytes,reviewSha256:latest.response.review?.review_sha256}}/>
  </Card>}
  {(latest?.operation==='chain1266_retire'||latest?.operation==='chain1266_retirement_status')&&<Card title="Retired Chain 1266 gateway">
   <p role="status">{latest.response.removed?'The target verified its retired Chain 1266 installation is gone.':'The target still has reviewed Chain 1266 files.'}</p>
   <Detail data={{reviewSha256:latest.response.review?.review_sha256,paths:Object.keys(latest.response.review?.paths??{})}}/>
  </Card>}
  {latest&&!['chain1266_retire','chain1266_retirement_status','chain1266_relocate_records','chain1266_relocation_records_status','chain1266_relocate','chain1266_relocation_status','legacy_gateway_root_retire','legacy_gateway_service_status','legacy_gateway_service_stop','legacy_gateway_plan','legacy_peer_preflight','legacy_peer_key_read','legacy_peer_retire','legacy_peer_retire_status','target','health','inventory','vpn_status','register','identity_status','formation_status','identity_preflight','formation_preflight','genesis_binding_preflight','genesis_bind','identity_generate','genesis_stage_preflight','recovery_preflight'].includes(latest.operation)&&(!(tab==='Performance'||tab==='Logs')||latest.operation!=='diagnostics')&&<Card title={`${localResult?'Local result':'Controller result'} · ${localResult?.label??labelFor(latest.operation)}`}>
   <p>Received {new Date(latest.receivedAt).toISOString()} from {localResult?.source??'the selected target'}. {localResult?'No host was contacted. This is not remote authentication or node health evidence.':'This response is not a durable job record or proof of consensus readiness.'}</p>
   {!!Object.keys(latest.parameters).length&&!latest.operation.startsWith('gateway_admission_')&&!latest.operation.startsWith('gateway_target_')&&<Detail data={{submittedPublicParameters:latest.parameters}}/>}<Detail data={latest.response}/>
  </Card>}
 </div>;
}

function ControllerReceipt({receivedAt}){
 const [now,setNow]=useState(Date.now);
 useEffect(()=>{setNow(Date.now());const timer=setInterval(()=>setNow(Date.now()),15000);return()=>clearInterval(timer);},[receivedAt]);
 return <p role="status">Source: native target controller · Response received {new Date(receivedAt).toISOString()} · {now-receivedAt>=60000?'Older than one minute':'Read within the past minute'}</p>;
}
