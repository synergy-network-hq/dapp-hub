import {checksumWalletBody, isNativeAddress} from "../../../../../PortableSSD/02-Synergy-Network/30-Shared/21-Aegis-Engine/synergy-address-engine/bindings/javascript/index.js";

// The checksum covers only the 20-byte body. It establishes presentation,
// never possession, registration or validator authority.
export function validatorPresentation(value, {allowHistorical = true} = {}) {
 if (typeof value === 'string' && value.length === 45 && /^synv1[0-9a-fA-F]{40}$/.test(value)
  && checksumWalletBody(value.slice(5)) === value.slice(5)) {
  return {address: value, format: 'compact'};
 }
 if (!allowHistorical || typeof value !== 'string') throw Error('Enter the exact checksummed Class I validator address.');
 if (isNativeAddress(value, {expectedNodeClass: 1})) return {address: value, format: 'review'};
 // Never treat damaged compact text as a short historical monitor identifier.
 const address = value.trim().toLowerCase();
 if (!/^synv[a-z0-9]{34,37}$/.test(address)) throw Error('Invalid SYNV validator address or checksum.');
 return {address, format: 'historical'};
}

export function validatorIdentityText(value, options) {
 return validatorPresentation(value, options).address;
}

export function sameValidatorIdentity(reported, expected) {
 try { return validatorIdentityText(reported) === validatorIdentityText(expected); }
 catch { return false; }
}
