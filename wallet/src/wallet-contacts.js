import {canSaveContactAddress,contactAddressProfile} from './wallet-address.js';
export const CONTACT_KEY='synergy-wallet-contacts:synergy-testnet-v3:1266:v1';
export function readContacts(storage,key=CONTACT_KEY){
 let raw;try{raw=storage.getItem(key);}catch{throw Error('The Wallet address book could not be read. Check device storage and retry.');}
 if(raw===null)return [];
 if(raw.length>524288)throw new Error('Contacts exceed the supported storage size. The saved data has been retained.');
 let value;try{value=JSON.parse(raw);}catch{throw new Error('Contacts could not be read. The saved data has been retained.');}
 if(!Array.isArray(value)||value.length>200||value.some(item=>!item||typeof item!=='object'||Array.isArray(item)||Object.keys(item).some(name=>!['id','name','address'].includes(name))||typeof item.id!=='string'||!item.id||item.id.length>100||typeof item.name!=='string'||!item.name.trim()||item.name.length>80||contactAddressProfile(item.address)===null)||new Set(value.map(item=>item.address)).size!==value.length||new Set(value.map(item=>item.id)).size!==value.length)throw new Error('Contacts are incompatible. The saved data has been retained.');
 return value;
}
export function matchesReviewedContact(current,reviewed){return !!current&&!!reviewed&&current.id===reviewed.id&&current.name===reviewed.name&&current.address===reviewed.address;}
function persistContacts(storage,items,key){
 try{storage.setItem(key,JSON.stringify(items));}
 catch{throw Error('Contact changes could not be saved. Check device storage and retry.');}
 return items;
}
export function saveContact(storage,{id,name,address,original},key=CONTACT_KEY){
 const current=readContacts(storage,key),label=String(name||'').trim(),recipient=typeof address==='string'?address.trim():'';
 if(!label||label.length>80)throw new Error('Enter a contact name of at most 80 characters.');
 const saved=id?current.find(item=>item.id===id):null;
 if(id&&!matchesReviewedContact(saved,original))throw new Error('The contact changed or was removed. Refresh the address book and reopen it before saving. Your draft has been retained.');
 if(!canSaveContactAddress(recipient,saved?.address))throw new Error('Enter a current Synergy address with its exact checksum.');
 if(current.some(item=>item.address===recipient&&item.id!==id))throw new Error('This address is already in your contacts.');
 if(!id&&current.length>=200)throw new Error('This address book supports up to 200 contacts.');
 const next={id:id||crypto.randomUUID(),name:label,address:recipient};
 const items=id?current.map(item=>item.id===id?next:item):[...current,next];
 return persistContacts(storage,items,key);
}
export function removeContact(storage,reviewed,key=CONTACT_KEY){
 const current=readContacts(storage,key);
 if(!matchesReviewedContact(current.find(item=>item.id===reviewed?.id),reviewed))throw new Error('The contact changed or was removed. Close this review, refresh the address book and review it again.');
 return persistContacts(storage,current.filter(item=>item.id!==reviewed.id),key);
}

export async function coordinateContactChange(change,{signal,canWrite,key=CONTACT_KEY}){
 const apply=()=>{
  signal.throwIfAborted();
  if(!canWrite())throw Error('The Wallet contact context changed. Review the current address book before trying again.');
  return change();
 };
 const locks=globalThis.navigator?.locks;
 if(typeof locks?.request!=='function')return apply();

 let entered=false;
 try{
  return await locks.request(key,{mode:'exclusive',ifAvailable:true},lock=>{
   entered=true;
   if(!lock)throw Error('Another Wallet window is writing the address book. Try this change again.');
   return apply();
  });
 }catch(error){
  if(entered)throw error;
  throw Error('The address book could not coordinate this change. Try again.');
 }
}
