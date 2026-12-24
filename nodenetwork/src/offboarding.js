import {nodeNetworkTarget} from './nodeNetwork.js';

export const removalRoot = '/opt/synergy';

// D06 §8, D17 package removal, D18 §7.4 and Validator §13.6.
// This panel has only two local observations. Neither can establish a
// protected request, effective membership, custody or financial results.
export function offboardingReview({jobs, service}) {
 const unknown = 'Unverified here.';
 return [
  {id:'request', check:'Community exit request', evidence:unknown,
   next:'The authenticated owner requests retirement through the protected native workflow. This review cannot submit that request.'},
  {id:'effective', check:'Effective retirement', evidence:unknown,
   next:'Duties continue until the verified effective transition. A service stop, uninstall, timeout or VPN outage never requests retirement.'},
  {id:'obligations', check:'Remaining obligations', evidence:unknown,
   next:'Check the finalized obligations and any claims that apply to this validator.'},
  {id:'principal', check:'Principal withdrawal', evidence:unknown,
   next:'Actual staked principal matures 30 calendar days from effective staking exit. Check any applicable claims before withdrawal.'},
  {id:'reward', check:'Terminal rewards', evidence:unknown,
   next:'Funded rewards settle independently. Pending rewards do not delay eligible principal withdrawal.'},
  {id:'signer', check:'Signing authority', evidence:unknown,
   next:'Signing authority ends at effective retirement. Preserve the final signing evidence.'},
  {id:'vpn', check:'VPN cleanup', evidence:unknown,
   next:'The coordinator automatically withdraws access at effective retirement and reconciles provider deletion, even if the host is offline.'},
  {id:'service', check:'Local service', evidence:service,
   next:'A saved observation reports the service state at capture only.'},
  {id:'jobs', check:'Local jobs', evidence:jobs,
   next:'Reconcile uncertain operations using their original request identities.'},
  {id:'retention', check:'Installation removal', evidence:unknown,
   next:'Verify the applicable retirement or service withdrawal and custody preservation plan before removing the installation.'},
 ];
}

export function removalScope(target) {
 if (target?.root !== removalRoot) return null;
 try {
  const configured = nodeNetworkTarget(target);
  return {
   kind: configured.kind,
   host: configured.kind === 'remote' ? configured.host : null,
   port: configured.kind === 'remote' ? configured.port ?? 22 : null,
   root: configured.root,
   ...(configured.guest?{guest:{...configured.guest}}:{}),
  };
 } catch {
  return null;
 }
}

export function sameRemovalScope(first, second) {
 return Boolean(first && second && first.kind === second.kind && first.host === second.host
  && first.port === second.port && first.root === removalRoot && second.root === removalRoot
  && JSON.stringify(first.guest??null) === JSON.stringify(second.guest??null));
}

export function uninstallParameters(scope, confirmation) {
 if (!removalScope(scope) || confirmation !== removalRoot) throw Error('Type /opt/synergy exactly to confirm the destructive root.');
 return {confirmation};
}
