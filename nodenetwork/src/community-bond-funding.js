import {isAccountAddress} from "../../../../../PortableSSD/02-Synergy-Network/30-Shared/21-Aegis-Engine/synergy-address-engine/bindings/javascript/index.js";
import {createElement as h} from 'react';
import {amount} from '@synergy-network/dapp-data-view';
import {sameR1NetworkCoordinate} from '@synergy-network/dapp-data-view/r1-read-contract';
import {validatorIdentityText} from './node-identity-text.js';

function nwei(text) {
 if (typeof text !== 'string' || !/^(0|[1-9][0-9]{0,38})$/.test(text)) return null;
 const value = BigInt(text);
 return value < (1n << 128n) ? value : null;
}

const money = value => `${amount(value.toString())} tSNRG (${value} nWei)`;

// D19 §7 step 3. Presentation only. The native workflow supplies the
// original D14 intent and the sender's finalized free principal after
// other obligations, before this intent's fee. Never use total stake,
// the public validator record or a pending transfer as funding.
export function CommunityBondFunding({intent, network, owner, validator, freeNwei}) {
 if (intent?.operation !== 'stake_position_create' || intent.args?.kind !== 0
  || network?.chain_id !== '9969' || !sameR1NetworkCoordinate(intent.network, network)
  || !isAccountAddress(owner) || intent.sender !== owner
  || intent.args.validator !== validator) return null;
 try {validatorIdentityText(validator, {allowHistorical:false});} catch {return null;}

 const principal = nwei(intent.args.amount_nwei);
 const free = nwei(freeNwei);
 const fee = nwei(intent.max_fee_nwei);
 const payer = intent.sponsor === null ? owner : intent.sponsor;
 if (principal !== 50_000_000_000_000n || free === null || fee === null
  || !isAccountAddress(payer)) {
  return h('p', {role:'status'}, 'The community bond shortfall needs the selected principal, spendable funds and fee terms.');
 }

 const feeReserve = payer === owner ? fee : 0n;
 const principalGap = free < principal ? principal - free : 0n;
 const remaining = free > principal ? free - principal : 0n;
 const feeGap = remaining < feeReserve ? feeReserve - remaining : 0n;
 const gap = principalGap + feeGap;
 return h('section', {'aria-label':'Community validator bond'},
  h('h4', null, 'Community validator bond · Testnet 9969'),
  h('p', null, 'Validator ', validator),
  h('p', null, 'Funding account ', owner),
  h('p', null, 'Own principal ', money(principal)),
  h('p', null, 'Spendable funds ', money(free)),
  h('p', null, 'Maximum fee ', money(fee), ' · Payer ', payer),
  gap > 0n && h('p', null, 'Principal shortfall ', money(principalGap),
   ' · Fee reserve shortfall for this account ', money(feeGap)),
  h('p', {role:'status'}, gap > 0n
   ? `Funding shortfall ${money(gap)}. Additional funds must finalize before this account can cover the original request.`
   : 'The funding account covers its share of this request. The bond still requires a finalized lock.'));
}
