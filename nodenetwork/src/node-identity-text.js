import {isNativeAddress} from "../../../../../PortableSSD/02-Synergy-Network/21-Aegis-Engine/synergy-address-engine/bindings/javascript/index.js";
// Current presentation is exact; explicit historical inspection is separate.
export function validatorIdentityText(value,{allowHistorical=true}={}){
 if(isNativeAddress(value,{expectedNodeClass:1}))return value;
 if(typeof value!=='string'||value.includes('.')||!allowHistorical)throw Error('Enter the exact case-sensitive Class I review identity. Syntax alone is not issuance or authority.');
 const historical=value.trim().toLowerCase();
 if(!/^synv[a-z0-9]{34,92}$/.test(historical))throw Error('Invalid historical validator address.');
 return historical;
}
export function sameValidatorIdentity(reported,expected){
 try{const canonical=validatorIdentityText(expected);return validatorIdentityText(reported,{allowHistorical:!isNativeAddress(canonical)})===canonical;}catch{return false;}
}
