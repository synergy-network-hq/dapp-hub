import {validatorIdentityText} from './node-identity-text.js';

const lifecycle = ['registered', 'starting', 'running', 'restarting', 'stopping', 'stopped', 'failed'];
const health = ['healthy', 'degraded', 'unhealthy'];
const readiness = ['ready', 'pending', 'blocked'];
const fieldCount = (value, count) => value && typeof value === 'object'
 && !Array.isArray(value) && Object.keys(value).length === count;

export const nodeServiceActions = Object.freeze(['start','stop','restart']);

export function nodeServiceActionObservation(operation,value) {
 if (!nodeServiceActions.includes(operation) || !fieldCount(value,2) || value.requested !== operation || value.healthNotInferred !== true) {
  throw Error('Node service action outcome is uncertain. Inspect the selected controller before another change.');
 }
 return {requested:operation,healthNotInferred:true};
}

export function serviceActionLabel(operation,state) {
 const verb={start:'Start',stop:'Stop',restart:'Restart'}[operation];
 if(!verb)return null;
 return `${verb} ${state?.installed_role==='rpc_gateway'?'gateway relay':state?.installed_role==='sentry'?'Sentry forwarder':state?.installed_role==='validator'?'validator':'selected service'}`;
}

export function gatewayHealthObservation(v){
 const keys=['schema','observed_at_ms','role','relay','vpn','admission_custody_verified','consensus_participant','configured_loopback','production_qualified'];
 const exact=(v,k)=>fieldCount(v,k.length)&&k.every(key=>Object.hasOwn(v,key));
 const u53=n=>Number.isSafeInteger(n)&&n>=0;
 const error=()=>{throw Error('Unsupported gateway relay observations. Reachability and consensus were not inferred.');};
 if(!exact(v,keys)||v.schema!=='nodenetwork-gateway-health-v1'||v.role!=='rpc_gateway'||!u53(v.observed_at_ms)||v.observed_at_ms===0||v.admission_custody_verified!==true||v.consensus_participant!==false||v.configured_loopback!==true||v.production_qualified!==false)error();
 if(!exact(v.relay,['unit','state','pid'])||v.relay.unit!=='synergy-canary-rpc-relay.service'||!['unregistered','active','inactive','failed','activating','deactivating','reloading','maintenance','refreshing'].includes(v.relay.state)||(v.relay.state==='unregistered'?v.relay.pid!==null:!u53(v.relay.pid)))error();
 if(!exact(v.vpn,['registered','enrollment_recorded','server_bound','connected'])||!Object.values(v.vpn).every(x=>typeof x==='boolean')||(v.vpn.connected&&(!v.vpn.registered||!v.vpn.enrollment_recorded)))error();
 return {...v,relay:{...v.relay},vpn:{...v.vpn}};
}

export function nodeServiceRegistrationObservation(value) {
 if(fieldCount(value,4)&&value.schema==='nodenetwork-service-registration-v1'&&value.services_started===false&&value.boot_enabled===false&&Array.isArray(value.services)&&[['node','vpn'],['node','vpn','canary-rpc-relay'],['rpc-sentry','vpn']].some(ids=>JSON.stringify(ids)===JSON.stringify(value.services)))return {services:[...value.services]};
 const registered=value?.registered;
 const expected=['/etc/systemd/system/synergy-node.service','/etc/systemd/system/synergy-vpn.service'];
 if (!fieldCount(value,3) || value.services_started !== false || value.boot_enabled !== false
  || !Array.isArray(registered) || ![2,3].includes(registered.length)
  || registered[0]!==expected[0] || registered[1]!==expected[1]
  || (registered.length===3&&registered[2]!=='/etc/systemd/system/synergy-canary-rpc-relay.service')) {
  throw Error('Service registration outcome is uncertain. Inspect the selected target before another change.');
 }
 return {services:registered.length===3?['node','vpn','canary-rpc-relay']:['node','vpn']};
}

// Only the native health projection contains an operator notice. A public tip,
// a saved artifact or a staged download never establishes an installed version.
export function validatorUpdateObservation(health, profile) {
 const update = health?.software_releases;
 if (update === undefined) return null;
 const invalid = () => { throw Error('Unsupported validator update observation.'); };
 if (!fieldCount(health, 3) || health.schema_version !== 1 || !Object.hasOwn(health, 'services')
  || !fieldCount(update, 6) || update.chain_id !== 9969
  || !/^[a-f0-9]{128}$/.test(update.nic) || !/^[a-f0-9]{96}$/.test(update.genesis)
  || !Array.isArray(update.components) || !update.components.length) invalid();
 if (profile && (Number(profile.chainId) !== update.chain_id || profile.nic !== update.nic
  || profile.genesisHash !== update.genesis)) invalid();
 const validator = validatorIdentityText(update.validator_address, {allowHistorical:false});
 const seen = new Set();
 const version = text => typeof text === 'string' && /^(?:0|[1-9][0-9]{0,9})(?:\.(?:0|[1-9][0-9]{0,9})){2}$/.test(text)
  && text.split('.').every(part => Number(part) <= 4294967295);
 const components = update.components.map(row => {
  if (!fieldCount(row, 5)) invalid();
  const {component, installed, latest, remaining_seconds:seconds, stop_required:expired} = row;
  if (!['PoSy','QACE','Node'].includes(component) || seen.has(component)
   || !version(installed) || !version(latest)
   || !(seconds === null || Number.isInteger(seconds) && seconds >= 0 && seconds <= 86400)
   || expired !== (seconds === 0)) invalid();
  const old = installed.split('.').map(Number), next = latest.split('.').map(Number);
  const changed = next.findIndex((part, i) => part !== old[i]);
  if (changed < 0 || next[changed] < old[changed]) invalid();
  seen.add(component);
  return {component, installed, latest, seconds, expired};
 });
 const {stopped} = update;
 if (stopped !== null && !(typeof stopped === 'boolean' && components.some(row => row.expired))) invalid();
 return {validator, components, stopped};
}

// The native health projection contains service observations only. Never interpret
// service count/readiness or additional caller fields as a validator denominator.
export function targetHealthObservation(value) {
 if(value?.schema==='nodenetwork-gateway-health-v1')return gatewayHealthObservation(value);
 if(value?.schema==='nodenetwork-sentry-health-v1'){
  if(!fieldCount(value,7)||value.role!=='sentry'||typeof value.commissioned!=='boolean'
   ||!fieldCount(value.forwarder,2)||!Number.isSafeInteger(value.forwarder.pid)||value.forwarder.pid<0
   ||value.forwarder.pid===1||value.forwarder.active!==(value.forwarder.pid>1)
   ||!fieldCount(value.vpn,3)||!['connected','retired','server_bound'].every(k=>typeof value.vpn[k]==='boolean')
   ||value.consensus_started!==false||value.finality_inferred!==false)throw Error('Unsupported Sentry service health evidence.');
  return value;
 }
 const unsupported = 'The selected controller returned unsupported service health evidence.';
 const update = validatorUpdateObservation(value);
 if (update && value.services === null) throw Error('The update notice is available. The validator did not report service health.');
 if (!fieldCount(value, update ? 3 : 2) || value.schema_version !== 1
  || !Array.isArray(value.services) || value.services.length > 128) {
  throw Error(unsupported);
 }
 const seen = new Set();
 return value.services.map(service => {
  if (!fieldCount(service, 4)) throw Error(unsupported);
  const {id, state, health: reportedHealth, readiness: reportedReadiness} = service;
  if (typeof id !== 'string' || !id.length || id.length > 64 || /[^a-z0-9-]/.test(id) || seen.has(id)
   || !lifecycle.includes(state) || !health.includes(reportedHealth) || !readiness.includes(reportedReadiness)) {
   throw Error(unsupported);
  }
  seen.add(id);
  return {id, state, health: reportedHealth, readiness: reportedReadiness};
 });
}
