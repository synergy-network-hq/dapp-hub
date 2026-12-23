import {nodeNetworkTarget} from './nodeNetwork.js';

export const requestOperations = Object.freeze([
 'authorization_stage','update_stage','bare_bootstrap_rollback','gateway_management_access_cleanup','control_restore','controller_ssh_repair','gateway_install','gateway_target_generate','gateway_target_commission','gateway_admission_prepare','gateway_admission_sign','gateway_metadata_restore','network_formation_prepare','network_formation_sign','network_transport_prepare','network_transport_sign','treasury_send_prepare','treasury_send_submit','validator_admission_prepare','validator_admission_import_chain','validator_admission_import_shadow','membership_retirement_approve','membership_retirement_fee_prepare','membership_retirement_submit','ethereum_activation_approve','ethereum_activation_fee_prepare','ethereum_activation_submit','wallet_release_authoring_prepare','wallet_release_authoring_sign','wallet_release_delegate_issuer','treasury_prepare','guest_create','guest_stop','guest_resume','guest_remove',
 'sentry_install','sentry_commission','gateway_route_update','validator_ingress_update','validator_ingress_start','validator_ingress_stop',
 'bootstrap', 'install', 'r1_identity_generate', 'identity_generate', 'formation_prepare', 'genesis_stage', 'genesis_bind', 'commission', 'register', 'vpn_reauthorize','vpn_enroll', 'vpn_stop','vpn_resume','boot_policy', 'start', 'stop', 'restart', 'upgrade', 'uninstall',
]);

export const requestStatusOptions = [
 {id: 'all', label: 'All requests'},
 {id: 'unresolved', label: 'Unknown or uncertain outcomes'},
 {id: 'responses', label: 'Responses or verified outcomes'},
 {id: 'verified', label: 'Durable target outcomes verified'},
 {id: 'absence', label: 'Bootstrap absence verified'},
 {id: 'stopped', label: 'Guest resume stopped'},
 {id: 'not-applied', label: 'Operation not applied'},
 {id: 'reported-ok', label: 'Controller reported ok'},
 {id: 'refused', label: 'Controller reported refusal'},
];

function requestOutcome(record) {
 if (record.state === 'verified_vpn_resume_failed') return 'refused';
 if (record.state === 'verified_target_outcome') return 'verified';
 if (record.state === 'verified_bootstrap_absence') return 'absence';
 if (record.state === 'verified_guest_resume_stopped') return 'stopped';
 if (record.state === 'verified_treasury_prepare_not_applied' || record.state === 'verified_readiness_not_applied' || record.state === 'verified_commission_not_applied') return 'not-applied';
 if (record.state === 'verified_transport_not_applied') return 'not-applied';
 if (record.state === 'verified_upgrade_not_applied' || record.state === 'verified_gateway_start_not_applied' || record.state === 'verified_gateway_metadata_not_applied') return 'not-applied';
 if (record.state !== 'response_received') return 'unresolved';
 return record.response_ok ? 'reported-ok' : 'refused';
}

export function requestStatusLabel(record) {
 if (record.state === 'dispatch_intent') return 'Outcome unknown · dispatch recorded';
 if (record.state === 'uncertain') return 'Outcome uncertain';
 if (record.state === 'verified_target_outcome') return 'Durable target outcome verified';
 if (record.state === 'verified_bootstrap_absence') return 'Bootstrap absence verified · not completed';
 if (record.state === 'verified_guest_resume_stopped') return 'Guest resume stopped · not completed';
 if (record.state === 'verified_treasury_prepare_not_applied') return 'Treasury preparation not applied · fresh quote and separate confirmation required';
 if (record.state === 'verified_commission_not_applied') return 'Commission not applied · fresh readiness and separate confirmation required';
 if (record.state === 'verified_readiness_not_applied') return 'Readiness authorization not applied · fresh collection and separate confirmation required';
 if (record.state === 'verified_transport_not_applied') return 'Transport authorization not applied · separate staging confirmation required';
 if (record.state === 'verified_upgrade_not_applied') return 'Upgrade not applied · unchanged installation verified';
 if (record.state === 'verified_vpn_resume_failed') return 'VPN resume failed · original request retained';
 if (record.state === 'verified_gateway_metadata_not_applied') return 'Gateway management authorization not applied · original request retained';
 if (record.state === 'verified_gateway_start_not_applied') return 'Gateway start not applied · inactive relay verified';
 return requestOutcome(record) === 'reported-ok' ? 'Controller reported ok' : 'Controller reported refusal';
}

export function filterRequests(records, {status, operation, target}) {
 return records.filter(record =>
  (status === 'all' || requestOutcome(record) === status
   || (status === 'responses' && ['response_received','verified_target_outcome','verified_bootstrap_absence','verified_guest_resume_stopped','verified_upgrade_not_applied','verified_gateway_start_not_applied','verified_gateway_metadata_not_applied','verified_vpn_resume_failed','verified_transport_not_applied','verified_readiness_not_applied','verified_commission_not_applied','verified_treasury_prepare_not_applied'].includes(record.state)))
  && (operation === 'all' || record.operation === operation)
  && (!target || record.target_digest === target),
 );
}

function matchesUnresolvedDispatch(record, fingerprint) {
 return Boolean(record && fingerprint && record.target_digest === fingerprint && ['dispatch_intent', 'uncertain'].includes(record.state));
}

export function matchesUnresolvedServiceDispatch(record, fingerprint) {
 return matchesUnresolvedDispatch(record, fingerprint) && ['register', 'start', 'restart', 'stop'].includes(record.operation);
}

export const custodyReceiptOperations = Object.freeze(['genesis_stage', 'genesis_bind', 'formation_prepare', 'identity_generate']);

export function matchesUnresolvedCustodyReceipt(record, fingerprint) {
 return matchesUnresolvedDispatch(record, fingerprint) && custodyReceiptOperations.includes(record.operation);
}

export function matchesUnresolvedSoftwareReceipt(record, fingerprint) {
 return matchesUnresolvedDispatch(record, fingerprint) && ['install','upgrade'].includes(record.operation);
}

export function retainsUnresolvedDispatch(records, reviewed, fingerprint) {
 const record = records.find(entry => entry.id === reviewed.id);
 return matchesUnresolvedDispatch(reviewed, fingerprint) && matchesUnresolvedDispatch(record, fingerprint)
  && ['operation', 'request_digest', 'state', 'recorded_at_ms', 'observed_at_ms'].every(field => record[field] === reviewed[field]);
}

const pin = value => typeof value === 'string' && value.length === 64 && /^[a-f0-9]{64}$/.test(value);
const timestamp = value => Number.isSafeInteger(value) && value >= 0 && value <= 8_640_000_000_000_000;
const validState = record => {
 if (record.state === 'dispatch_intent') return record.observed_at_ms === null && record.response_ok === null;
 if (!timestamp(record.observed_at_ms)) return false;
 if (record.state === 'uncertain') return record.response_ok === null;
 if (record.state === 'verified_bootstrap_absence') return record.operation === 'bootstrap' && record.response_ok === null && record.observed_at_ms >= record.recorded_at_ms;
 if (record.state === 'verified_treasury_prepare_not_applied') return record.operation === 'treasury_send_prepare' && record.response_ok === false && record.observed_at_ms >= record.recorded_at_ms;
 if (record.state === 'verified_commission_not_applied') return record.operation === 'commission' && record.response_ok === false && record.observed_at_ms >= record.recorded_at_ms;
 if (['verified_transport_not_applied','verified_readiness_not_applied'].includes(record.state)) return record.operation === 'authorization_stage' && record.response_ok === false && record.observed_at_ms >= record.recorded_at_ms;
 if (record.state === 'verified_upgrade_not_applied') return record.operation === 'upgrade' && record.response_ok === false && record.observed_at_ms >= record.recorded_at_ms;
 if (record.state === 'verified_vpn_resume_failed') return record.operation === 'vpn_resume' && record.response_ok === false && record.observed_at_ms >= record.recorded_at_ms;
 if (record.state === 'verified_gateway_metadata_not_applied') return record.operation === 'gateway_metadata_restore' && record.response_ok === false && record.observed_at_ms >= record.recorded_at_ms;
 if (record.state === 'verified_gateway_start_not_applied') return record.operation === 'start' && record.response_ok === false && record.observed_at_ms >= record.recorded_at_ms;
 if (record.state === 'verified_guest_resume_stopped') return record.operation === 'guest_resume' && record.response_ok === false && record.observed_at_ms >= record.recorded_at_ms;
 if (record.state === 'verified_target_outcome') return record.response_ok === true && ['upgrade','controller_ssh_repair','vpn_stop','vpn_resume','boot_policy','authorization_stage','update_stage','r1_identity_generate','identity_generate','network_formation_prepare','network_formation_sign','network_transport_prepare','network_transport_sign','treasury_prepare','treasury_send_prepare','treasury_send_submit','validator_admission_prepare','validator_admission_import_chain','validator_admission_import_shadow','membership_retirement_approve','membership_retirement_fee_prepare','membership_retirement_submit','ethereum_activation_approve','ethereum_activation_fee_prepare','ethereum_activation_submit','wallet_release_authoring_prepare','wallet_release_authoring_sign','wallet_release_delegate_issuer','guest_create','guest_resume','formation_prepare','genesis_stage', 'genesis_bind','gateway_admission_prepare','gateway_admission_sign','gateway_install','gateway_target_generate','gateway_target_commission','sentry_install','sentry_commission','gateway_route_update','validator_ingress_update'].includes(record.operation);
 return record.state === 'response_received' && typeof record.response_ok === 'boolean';
};
const historyLimit = 256;

// Only the native journal knows the current installation incarnation. Never
// infer its scope from a renderer hash of a host name or a cached receipt.
export async function configuredTargetFingerprint(target, readScope = async selected =>
 (await import('./native-services.js')).nodeNetworkRequestScope(selected)) {
 if (target?.root !== '/opt/synergy' || (target.kind === 'local' && (target.host != null || target.port != null))) {
  throw Error('A supported configured target is required to filter local history.');
 }
 const selected = nodeNetworkTarget(target);
 const scope = await readScope(selected);
 if (!scope || Object.keys(scope).length !== 1 || !pin(scope.targetDigest)) {
  throw Error('The native target journal scope is unavailable. No configured-target match is inferred.');
 }
 return scope.targetDigest;
}

export function parseRequestHistory(value) {
 if (
  value?.schema !== 'nodenetwork-local-requests-v1' || value.limit !== historyLimit
  || value.remoteJobRecovery !== false || value.automaticReplay !== false
  || !Array.isArray(value.records) || value.records.length > value.limit
  || value.records.some(record =>
   !record || record.version !== 1 || !pin(record.id) || !pin(record.target_digest)
   || !pin(record.request_digest) || !requestOperations.includes(record.operation)
   || !timestamp(record.recorded_at_ms) || !validState(record),
  )
  || new Set(value.records.map(record => record.id)).size !== value.records.length
 ) throw Error('Local request history returned an unsupported record. History is unavailable; no empty or completed state is inferred.');
 return value;
}

export function reviewRequestSelection(value, ids, reviewedAt = Date.now()) {
 const {records} = parseRequestHistory(value);
 if (!Array.isArray(ids) || !ids.length || ids.length > historyLimit || ids.some(id => !pin(id))
  || new Set(ids).size !== ids.length || !timestamp(reviewedAt)) {
  throw Error('Select supported local journal records before reviewing an export.');
 }
 const wanted = new Set(ids);
 const selected = records.filter(record => wanted.has(record.id));
 if (selected.length !== ids.length) throw Error('The selected records changed. Refresh local history and select them again.');
 return {
  schema: 'nodenetwork-local-request-summary-v1',
  reviewedAt: new Date(reviewedAt).toISOString(),
  records: selected.map(record => ({
   localRequestId: record.id,
   operation: record.operation,
   state: record.state,
   controllerReportedOk: record.response_ok,
   dispatchRecordedAt: new Date(record.recorded_at_ms).toISOString(),
   outcomeRecordedAt: record.observed_at_ms === null ? null : new Date(record.observed_at_ms).toISOString(),
  })),
 };
}
