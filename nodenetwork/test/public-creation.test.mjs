import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {transformWithOxc} from 'vite';
import {nodeRoleCatalog} from '../src/operator-workflow.js';
import {networkProfileSchema,networkProfileStoreKey,networkTargetKey,readNetworkProfiles,signedOriginFiles} from '../src/network-provisioning.js';

async function jsx(name,flag){
 let source=await readFile(new URL('../src/'+name,import.meta.url),'utf8');
 source=source.replaceAll('import.meta.env',JSON.stringify({VITE_SYNERGY_NODENETWORK_SENTRY_RECOVERY:flag}));
 if(source.includes("'./WorkspaceUI.jsx'"))source=source.replace("'./WorkspaceUI.jsx'",JSON.stringify(await jsx('WorkspaceUI.jsx')));
 source=source.replace(/(['"])(\.\/[^'"]+\.js)\1/g,(_,quote,path)=>JSON.stringify(new URL('../src/'+path.slice(2),import.meta.url).href));
 const {code}=await transformWithOxc(source,name,{jsx:{runtime:'automatic'}});
 return 'data:text/javascript;base64,'+Buffer.from(code.replace(/(['"])(react(?:\/jsx-runtime)?)\1/g,(_,quote,path)=>JSON.stringify(import.meta.resolve(path)))).toString('base64');
}
const {NetworkProvisioning,useNetworkProvisioning,isPublicProvisioningProfile,publicCreationRoles,PublicNodeWorkspace}=await import(await jsx('NetworkProvisioning.jsx'));
const common={schema:networkProfileSchema,network_name:'Fixture',network_id:'fixture-network',chain_id:99999,node_name:'fixture-node',genesis_hash:'a'.repeat(64),origin:Object.fromEntries(signedOriginFiles.map(name=>[name,'b'.repeat(64)]))};
const validator={...common,profile_id:'public-validator',role:'validator',gateway:null};
const gateway={...common,profile_id:'internal-gateway',role:'rpc_gateway',gateway:{public_hostname:'rpc.example.test',listen_address:'127.0.0.1:8552',validator_address:'synv1fixture',sentry_endpoints:['8.8.8.8:8551','9.9.9.9:8551'],allowed_origins:[],tls:'required',protocol:'synergy-json-rpc-v1'}};
const sentry={...common,profile_id:'internal-sentry',role:'sentry',sentry:{listen:'1.1.1.1:8551',gateway_ip:'8.8.4.4',validator_address:'synv1fixture',validator_rpc_port:8551,vpn_provider_sha256:'c'.repeat(64),vpn_credential_locator_sha256:'d'.repeat(64)}};
const target={kind:'remote',host:'fixture.example',port:22,root:'/opt/synergy'};

test('creation hides infrastructure roles while retaining other declared public roles',()=>{
 const roles=nodeRoleCatalog(['validator','rpc_gateway','sentry','indexer','bootstrap','seed','bootseed','ai_compute','observer_light']);
 const original=JSON.stringify(roles);
 assert.deepEqual(publicCreationRoles(roles).map(role=>role.id),['validator','ai_compute','observer_light']);
 assert.equal(JSON.stringify(roles),original);
 assert.equal(isPublicProvisioningProfile(gateway),false);assert.equal(isPublicProvisioningProfile(sentry),false);
 assert.equal(isPublicProvisioningProfile(validator),true);
});

test('actual creation renderer offers Validator and no Gateway/Sentry provisioning controls',()=>{
 for(const selected of [null,validator,gateway,sentry]){
  const profiles={profiles:[validator,gateway,sentry],selected,error:'',save(){assert.fail('render must not save')},select(){assert.fail('render must not assign')},remove(){assert.fail('render must not remove')}};
  const before=JSON.stringify(profiles);
  const html=renderToStaticMarkup(createElement(NetworkProvisioning,{profiles,target}));
  assert.match(html,/<option value="validator" selected="">Validator<\/option>/);
  assert.match(html,/<option value="public-validator"/);
  for(const text of ['value="rpc_gateway"','value="sentry"','value="internal-gateway"','value="internal-sentry"','Open gateway setup','Open Sentry setup','Public Sentry routes','Sentry routes and VPN authorization','Save and use for this target'])assert.ok(!html.includes(text),text);
  if(selected===gateway||selected===sentry){assert.match(html,/infrastructure profile is retained/);assert.ok(!html.includes('Edit selected profile'));assert.ok(!html.includes('Remove saved draft'));}
  assert.equal(JSON.stringify(profiles),before);
 }
});

test('existing selected infrastructure records and assignments remain byte-for-byte in storage',()=>{
 const old=globalThis.localStorage;
 try{
  for(const selected of [gateway,sentry]){
   const raw=JSON.stringify({profiles:[validator,gateway,sentry],selections:{[networkTargetKey(target)]:selected.profile_id}});
   globalThis.localStorage={getItem(key){assert.equal(key,networkProfileStoreKey);return raw},setItem(){assert.fail('public rendering must not rewrite records')}};
   assert.deepEqual(readNetworkProfiles(localStorage).profiles,[validator,gateway,sentry]);
   let actual;
   function Probe(){actual=useNetworkProvisioning(target);return createElement(NetworkProvisioning,{profiles:actual,target});}
   renderToStaticMarkup(createElement(Probe));
   assert.deepEqual(actual.selected,selected);assert.deepEqual(actual.profiles,[validator,gateway,sentry]);
   assert.equal(localStorage.getItem(networkProfileStoreKey),raw);
  }
 }finally{if(old===undefined)delete globalThis.localStorage;else globalThis.localStorage=old;}
});

test('retained infrastructure profiles never mount user validator setup or controller',()=>{
 for(const profile of [gateway,sentry,...['indexer','bootstrap','seed','bootseed'].map(role=>({role}))]){
  let mounted=false;
  function ValidatorController(){mounted=true;return createElement('button',{},'Generate validator custody');}
  const html=renderToStaticMarkup(createElement(PublicNodeWorkspace,{profile},createElement(ValidatorController)));
  assert.equal(mounted,false);assert.match(html,/will not provision or manage this target as a validator/);
  assert.ok(!html.includes('Generate validator custody'));
 }
 for(const profile of [null,validator]){
  const html=renderToStaticMarkup(createElement(PublicNodeWorkspace,{profile},createElement('button',{},'Existing validator workflow')));
  assert.match(html,/Existing validator workflow/);
 }
});

test('the renderer preserves validator ingress and the native controller rejects internal Sentry operations',async()=>{
 const source=await readFile(new URL('../src/NodeNetwork.jsx',import.meta.url),'utf8');
 assert.ok(source.includes('const rpcSetupTab=sentryRecoveryEnabled?'));
 assert.ok(source.includes('sentryRecoveryEnabled&&section==='));
 assert.ok(source.includes("<PublicNodeWorkspace profile={['overview','settings'].includes(section)?null:selectedNetwork}>"));
 const controller=await readFile(new URL('../src/NodeController.jsx',import.meta.url),'utf8');
 assert.ok(controller.includes('if (!sentryRecoveryEnabled && ('));
 assert.ok(controller.includes('sentryRecoveryEnabled&&isLegacySentryTarget(target)'));
 for(const operation of ['validator_ingress_update','validator_ingress_start','validator_ingress_stop'])assert.ok(controller.includes(operation));
 const dispatch=await readFile(new URL('../native/src/commands.rs',import.meta.url),'utf8');
 const request=await readFile(new URL('../native/src/node_controller.rs',import.meta.url),'utf8');
 const authorization=await readFile(new URL('../native/src/operator_authorization.rs',import.meta.url),'utf8');
 assert.doesNotMatch(dispatch,/\bsentry_access\b/);
 assert.match(dispatch,/request\.validate\(\)\?/);
 assert.match(request,/internal_infrastructure_operation\(&self\.operation\).*Internal Gateway\/Sentry management is outside user NodeNetwork/);
 assert.match(dispatch,/network_profile\.is_some\(\) \|\| recover_gateway_controller\.unwrap_or\(false\)/);
 assert.doesNotMatch(dispatch,/repair_installed_gateway_controller|prepare_existing_gateway_stage/);
 assert.match(authorization,/internal_infrastructure_operation\(&grant\.operation\)/);
});

test('retained infrastructure stays untouched when profiles change after the public view is opened',()=>{
 const old=globalThis.localStorage;
 try{
  let raw=JSON.stringify({profiles:[validator],selections:{}}),hook;
  globalThis.localStorage={getItem(){return raw},setItem(){assert.fail('internal profile or assignment changed')}};
  function Probe(){hook=useNetworkProvisioning(target);return null;}
  renderToStaticMarkup(createElement(Probe));
  for(const internal of [gateway,sentry]){
   raw=JSON.stringify({profiles:[validator,internal],selections:{[networkTargetKey(target)]:internal.profile_id}});
   assert.throws(()=>hook.save({...validator,profile_id:internal.profile_id}),/Synergy-operated/);
   assert.throws(()=>hook.save({...internal,profile_id:'new-internal'}),/Synergy-operated/);
   assert.throws(()=>hook.remove(internal.profile_id),/Synergy-operated/);
   assert.throws(()=>hook.select(internal.profile_id),/Synergy-operated/);
   assert.throws(()=>hook.select(validator.profile_id),/Synergy-operated/);
  }
 }finally{if(old===undefined)delete globalThis.localStorage;else globalThis.localStorage=old;}
});

test('user targets can still save, select and remove drafts alongside independent infrastructure records',()=>{
 const old=globalThis.localStorage;
 try{
  const retained={profiles:[gateway],selections:{[networkTargetKey({...target,host:'internal.example'})]:gateway.profile_id}};
  let raw=JSON.stringify(retained),hook;
  globalThis.localStorage={getItem(){return raw},setItem(key,value){assert.equal(key,networkProfileStoreKey);raw=value}};
  function Probe(){hook=useNetworkProvisioning(target);return null;}
  renderToStaticMarkup(createElement(Probe));
  hook.save(validator);
  hook.select(validator.profile_id);
  assert.deepEqual(JSON.parse(raw).selections,{...retained.selections,[networkTargetKey(target)]:validator.profile_id});
  hook.remove(validator.profile_id);
  assert.deepEqual(JSON.parse(raw),retained);
 }finally{if(old===undefined)delete globalThis.localStorage;else globalThis.localStorage=old;}
});

test('retired recovery flag cannot expose infrastructure or assign it to a user target',async()=>{
 const recovery=await import(await jsx('NetworkProvisioning.jsx','1'));
 const wrong=await import(await jsx('NetworkProvisioning.jsx','true'));
 const roles=nodeRoleCatalog(['validator','rpc_gateway','sentry','ai_compute']);
 for(const candidate of [recovery,wrong])assert.deepEqual(candidate.publicCreationRoles(roles).map(role=>role.id),['validator','ai_compute']);
 for(const selected of [gateway,sentry]){
  const profiles={profiles:[validator,gateway,sentry],selected,error:''};
  const html=renderToStaticMarkup(createElement(recovery.NetworkProvisioning,{profiles,target,openGatewaySetup(){}}));
  for(const text of ['value="rpc_gateway"','value="sentry"','value="internal-gateway"','value="internal-sentry"','Save and use for this target',selected===sentry?'Open Sentry setup':'Open gateway setup'])assert.ok(!html.includes(text),text);
  assert.doesNotMatch(renderToStaticMarkup(createElement(recovery.PublicNodeWorkspace,{profile:selected},createElement('span',{},'Recovery setup'))),/Recovery setup/);
  assert.doesNotMatch(renderToStaticMarkup(createElement(wrong.PublicNodeWorkspace,{profile:selected},createElement('span',{},'Recovery setup'))),/Recovery setup/);
 }
 const old=globalThis.localStorage;
 try{
  let raw=JSON.stringify({profiles:[validator,gateway,sentry],selections:{}}),hook;
  globalThis.localStorage={getItem(){return raw},setItem(key,value){assert.equal(key,networkProfileStoreKey);raw=value}};
  function Probe(){hook=recovery.useNetworkProvisioning(target);return null;}
  renderToStaticMarkup(createElement(Probe));
  assert.throws(()=>hook.save(sentry,true),/Engineering recovery settings are unavailable/);
  const result=JSON.parse(raw);
  assert.deepEqual(result.selections,{});
  assert.deepEqual(result.profiles.find(p=>p.profile_id===gateway.profile_id),gateway);
 }finally{if(old===undefined)delete globalThis.localStorage;else globalThis.localStorage=old;}
});
