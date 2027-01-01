import {useState} from 'react';
import {WorkspaceCard} from './WorkspaceUI.jsx';
import {
 networkProfileSchema, networkProfileStoreKey, networkTargetKey,
 readNetworkProfiles, sameNetworkProfile, signedOriginFiles, validateNetworkProfile,
} from './network-provisioning.js';

// Presentation opt-in only; all native release and target authorization gates remain mandatory.
export const sentryRecoveryEnabled = false; // Internal Gateway/Sentry operations are outside user NodeNetwork.
// The master can list the shared Bootseed role or either deployment profile.
const internalRoles = new Set(['rpc_gateway','sentry','indexer','bootseed','bootstrap','seed']);
const visibleProfile = isPublicProvisioningProfile;
function requireUserProfile(profile) {
 if (!visibleProfile(profile)) throw Error('Synergy-operated infrastructure profiles and assignments are retained outside user management.');
}
const routingFields = [['public_hostname','Public RPC hostname'],['listen_address','Loopback listener'],['validator_address','Authenticated validator identity'],['sentry_endpoints','Public Sentry IP and port, one per line'],['allowed_origins','Allowed HTTPS origins, one per line']];
const sentryFields = [['listen','Public Sentry IP and port'],['gateway_ip','Approved public gateway IP'],['validator_address','Authenticated validator identity'],['validator_rpc_port','Private validator RPC port'],['vpn_provider_sha256','Approved VPN provider SHA-256'],['vpn_credential_locator_sha256','Credential locator SHA-256']];
const gatewayDraft = () => ({public_hostname:'',listen_address:'',validator_address:'',sentry_endpoints:'',allowed_origins:'',tls:'required',protocol:'synergy-json-rpc-v1'});
const fields = [
 ['profile_id', 'Profile ID'], ['network_name', 'Network name'], ['network_id', 'Network ID'],
 ['chain_id', 'Chain ID'], ['genesis_hash', 'Logical Genesis SHA-256'], ['node_name', 'Node name'],
];
function emptyDraft() {
 return {
  schema: networkProfileSchema, ...Object.fromEntries(fields.map(([key]) => [key, ''])),
  role: 'validator', gateway: null,
  origin: Object.fromEntries(signedOriginFiles.map(name => [name, ''])),
 };
}

export function useNetworkProvisioning(target) {
 const [state, setState] = useState(() => {
  try {
   return {store: readNetworkProfiles(localStorage), error: ''};
  } catch (error) {
   return {store: {profiles: [], selections: {}}, error: error.message};
  }
 });
 const targetKey = networkTargetKey(target);
 const selected = state.store.profiles.find(profile => profile.profile_id === state.store.selections[targetKey]);

 function update(callback) {
  if (state.error) throw Error(state.error);
  const next = callback(readNetworkProfiles(localStorage));
  localStorage.setItem(networkProfileStoreKey, JSON.stringify(next));
  setState({store: next, error: ''});
 }

 function save(profile, selectForTarget = false) {
  if (selectForTarget && !sentryRecoveryEnabled) throw Error('Engineering recovery settings are unavailable.');
  if (selectForTarget && !targetKey) throw Error('Save the managed target before selecting its network profile.');
  requireUserProfile(profile);
  validateNetworkProfile(profile);
  update(store => {
   // Recheck the current record. Another Portal view can change it after render.
   const prior = store.profiles.find(value => value.profile_id === profile.profile_id);
   requireUserProfile(prior);
   const remaining = store.profiles.filter(value => value.profile_id !== profile.profile_id);
   if (remaining.length >= 64) throw Error('Remove a saved draft before adding another network profile.');
   const selections = prior && !sameNetworkProfile(prior, profile)
    ? Object.fromEntries(Object.entries(store.selections).filter(([, id]) => id !== profile.profile_id))
    : store.selections;
   return {
    profiles: [...remaining, profile],
    selections: selectForTarget ? {...selections, [targetKey]: profile.profile_id} : selections,
   };
  });
 }

 function select(profileId) {
  if (!targetKey) throw Error('Save the managed target before selecting its network profile.');
  update(store => {
   const selected = store.profiles.find(profile => profile.profile_id === profileId);
   if (!selected) throw Error('Save the profile before assigning it.');
   requireUserProfile(selected);
   requireUserProfile(store.profiles.find(profile => profile.profile_id === store.selections[targetKey]));
   return {...store, selections: {...store.selections, [targetKey]: profileId}};
  });
 }

 function remove(profileId) {
  update(store => {
   requireUserProfile(store.profiles.find(profile => profile.profile_id === profileId));
   return {
    profiles: store.profiles.filter(value => value.profile_id !== profileId),
    selections: Object.fromEntries(Object.entries(store.selections).filter(([, id]) => id !== profileId)),
   };
  });
 }

 return {profiles: state.store.profiles, selected, error: state.error, save, select, remove};
}

export function isPublicProvisioningProfile(profile) {
 return !internalRoles.has(profile?.role);
}

export function publicCreationRoles(roles) {
 return roles.filter(role => !internalRoles.has(role.id));
}

export function RetainedInfrastructureNotice() {
 return <WorkspaceCard title="Synergy-operated infrastructure"><p>This infrastructure profile is retained for Synergy-operated tooling. NodeNetwork manages user-operated roles; it will not provision or manage this target as a validator.</p></WorkspaceCard>;
}

export function PublicNodeWorkspace({profile,children}) {
 return visibleProfile(profile) ? children : <RetainedInfrastructureNotice/>;
}

export function NetworkProvisioning({profiles, target, openGatewaySetup}) {
 const [draft, setDraft] = useState(emptyDraft);
 const [error, setError] = useState('');
 const [notice, setNotice] = useState('');

 function change(key, value) {
  setDraft(previous => {
   if (key === 'role') {
    const {sentry,gateway,...common}=previous;
    return value === 'sentry' ? {...common,role:value,sentry:Object.fromEntries(sentryFields.map(([field])=>[field,'']))} : {...common,role:value,gateway:value === 'rpc_gateway' ? gatewayDraft() : null};
   }
   return {...previous,[key]:value};
  });
 }

 function edit(profile) {
  if (!visibleProfile(profile)) throw Error('Gateway and Sentry provisioning is managed by Synergy-operated tooling. Existing records are retained.');
  setDraft({...profile, chain_id: String(profile.chain_id), ...(profile.role === 'sentry' ? {sentry:{...profile.sentry,validator_rpc_port:String(profile.sentry.validator_rpc_port)}} : {gateway:profile.gateway ? {...profile.gateway,allowed_origins:profile.gateway.allowed_origins.join('\n'),...(Object.hasOwn(profile.gateway,'sentry_endpoints')?{sentry_endpoints:profile.gateway.sentry_endpoints.join('\n')}:{})} : null})});
  setError('');
  setNotice('');
 }

 function run(callback) {
  setError('');
  setNotice('');
  try { callback(); } catch (problem) { setError(problem.message); }
 }

 function draftProfile() {
  if (!/^[1-9][0-9]{0,15}$/.test(draft.chain_id)) throw Error('Enter a positive decimal chain ID.');
  if (!visibleProfile(draft)) throw Error('Gateway and Sentry provisioning is managed by Synergy-operated tooling.');
  if (!sentryRecoveryEnabled && profiles.profiles.some(profile => profile.profile_id === draft.profile_id && !isPublicProvisioningProfile(profile))) {
   throw Error('This profile ID belongs to retained Synergy-operated infrastructure. Choose another public profile ID.');
  }
  const profile={...draft,chain_id:Number(draft.chain_id)};
  if (draft.role === 'sentry') return validateNetworkProfile({...profile,sentry:{...draft.sentry,validator_rpc_port:Number(draft.sentry.validator_rpc_port)}});
  return validateNetworkProfile({...profile,gateway:draft.gateway ? {...draft.gateway,allowed_origins:draft.gateway.allowed_origins.split('\n').map(v=>v.trim()).filter(Boolean),...(Object.hasOwn(draft.gateway,'sentry_endpoints')?{sentry_endpoints:draft.gateway.sentry_endpoints.split('\n').map(v=>v.trim()).filter(Boolean)}:{})} : null});
 }

 async function importProfile(event) {
  const file = event.target.files?.[0];
  event.target.value = '';
  if (!file) return;
  setError('');
  setNotice('');
  try {
   if (file.size > 16384) throw Error('The public network profile exceeds 16 KiB.');
   edit(validateNetworkProfile(JSON.parse(await file.text())));
  } catch (problem) { setError(problem.message); }
 }

 function exportProfile() {
  run(() => {
   const url = URL.createObjectURL(new Blob([JSON.stringify(draftProfile(), null, 2) + '\n'], {type: 'application/json'}));
   const link = document.createElement('a');
   link.href = url;
   link.download = 'network-provisioning.json';
   link.click();
   setTimeout(() => URL.revokeObjectURL(url), 1000);
  });
 }

 const publicProfiles = profiles.profiles.filter(visibleProfile);
 const selectedPublic = profiles.selected && visibleProfile(profiles.selected) ? profiles.selected : null;
 return <WorkspaceCard title="Network Provisioning">
  <p className="small muted">Select a profile for this target. Native setup verifies its signed network artifacts before installation.</p>
  <label>Saved profiles<select value={selectedPublic?.profile_id ?? ''} disabled={!target || Boolean(profiles.error)}
   onChange={event => run(() => {
    if (!publicProfiles.some(profile => profile.profile_id === event.target.value)) throw Error('Choose a public node profile.');
    profiles.select(event.target.value); setNotice('Profile selected for the managed target.');
   })}>
   <option value="" disabled>Select a network profile</option>
   {publicProfiles.map(profile => <option key={profile.profile_id} value={profile.profile_id}>
    {profile.network_name} · {profile.chain_id} · {profile.node_name}
   </option>)}
  </select></label>
  {selectedPublic && <div className="native-actions">
   {sentryRecoveryEnabled && !isPublicProvisioningProfile(selectedPublic) && openGatewaySetup && <button type="button" onClick={openGatewaySetup}>{selectedPublic.role === 'sentry' ? 'Open Sentry setup' : 'Open gateway setup'}</button>}
   <button type="button" onClick={() => edit(selectedPublic)}>Edit selected profile</button>
   <button type="button" onClick={() => run(() => { profiles.remove(selectedPublic.profile_id); setNotice('Draft removed from this workspace.'); })}>Remove saved draft</button>
  </div>}
  {profiles.selected && !selectedPublic && <p className="small muted">The existing Synergy-operated infrastructure profile is retained. Gateway and Sentry provisioning is managed by Synergy tooling.</p>}
  <label>Import a public profile<input type="file" accept=".json,application/json" onChange={importProfile}/></label>
  <form className="native-grid" onSubmit={event => {
   event.preventDefault();
   run(() => { profiles.save(draftProfile()); setNotice('Profile draft saved.'); });
  }}>
   {fields.map(([key, label]) => <label key={key}>{label}<input value={draft[key]} onChange={event => change(key, event.target.value)} maxLength={128}/></label>)}
   <label>Managed node role<select value={draft.role} onChange={event => change('role', event.target.value)}>
    <option value="validator">Validator</option>
    {sentryRecoveryEnabled&&<><option value="rpc_gateway">RPC gateway</option><option value="sentry">Sentry</option></>}
   </select></label>
   {sentryRecoveryEnabled&&draft.gateway&&<details open><summary>Public Sentry routes</summary>{routingFields.filter(([key])=>Object.hasOwn(draft.gateway,key)).map(([key,label])=><label key={key}>{label}{['sentry_endpoints','allowed_origins'].includes(key)?<textarea rows={3} value={draft.gateway[key]} onChange={event=>change('gateway',{...draft.gateway,[key]:event.target.value})}/>:<input value={draft.gateway[key]} onChange={event=>change('gateway',{...draft.gateway,[key]:event.target.value})} maxLength={253}/>}</label>)}</details>}
   {sentryRecoveryEnabled&&draft.sentry&&<details open><summary>Sentry routes and VPN authorization</summary>{sentryFields.map(([key,label])=><label key={key}>{label}<input value={draft.sentry[key]} onChange={event=>change('sentry',{...draft.sentry,[key]:event.target.value})} maxLength={128}/></label>)}</details>}
   <details>
    <summary>Signed bootstrap and transport artifacts</summary>
    {signedOriginFiles.map(name => <label key={name}>{name} SHA-256<input value={draft.origin[name]} maxLength={64}
     onChange={event => change('origin', {...draft.origin, [name]: event.target.value})}/></label>)}
   </details>
   <div className="native-actions">
    <button type="submit" disabled={Boolean(profiles.error)}>Save profile draft</button>
    {sentryRecoveryEnabled&&target&&<button type="button" disabled={Boolean(profiles.error)} onClick={()=>run(()=>{profiles.save(draftProfile(),true);setNotice('Profile saved and selected for the managed target.');})}>Save and use for this target</button>}
    <button type="button" onClick={exportProfile}>Export profile</button>
    <button type="button" onClick={() => {setDraft(emptyDraft()); setError(''); setNotice('');}}>New profile</button>
   </div>
  </form>
  {(error || profiles.error) && <p role="alert">{error || profiles.error}</p>}
  {notice && <p role="status">{notice}</p>}
 </WorkspaceCard>;
}
