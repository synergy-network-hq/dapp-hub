import {isTauri,invoke} from '@tauri-apps/api/core';

// Native Core owns encoding, scope, signature verification and quorum. The
// renderer passes public review input and never a secret or signing transcript.
export async function governedActivation(target,operation,parameters) {
 if(!isTauri())throw Error('Governance requires the authenticated native Portal app.');
 if(!['prepare_review','review','approval_status','approve','assemble','fee_quote','fee_prepare','fee_status','submit'].includes(operation)&&!['prepare_review','review','approval_status','approve','assemble','fee_quote','fee_prepare','fee_status','submit'].map(v=>`membership_${v}`).includes(operation))throw Error('Unsupported governance operation.');
 return invoke('portal_nodenetwork_ethereum_activation',{target,operation,parameters});
}
export function activationPolicy(review) {
 const bytes=review?.draft?.spec?.policy_bytes;
 if(!Array.isArray(bytes)||bytes.length>16384||bytes.some(n=>!Number.isInteger(n)||n<0||n>255))throw Error('Native policy bytes are unavailable.');
 const policy=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(new Uint8Array(bytes)));
 if(!policy||typeof policy!=='object'||Array.isArray(policy))throw Error('Native policy is unavailable.');
 return policy;
}
