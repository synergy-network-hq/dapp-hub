import test from 'node:test';import assert from 'node:assert/strict';import{readFile}from'node:fs/promises';import{transformWithOxc}from'vite';import{createElement}from'react';import{renderToStaticMarkup}from'react-dom/server';import{workspaceOverviewState}from'../src/workspace-overview.js';
async function jsx(name){let source=await readFile(new URL('../src/'+name,import.meta.url),'utf8');source=source.replace("import {Copy} from '@synergy-network/portal-native/dapp-sdk';","const Copy=({label})=><button>{label}</button>;").replace(/^import '\.\/[^']+\.css';\n/gm,'').replace("import nodeNetworkLogo from '../assets/workspace-logo.png?no-inline';","const nodeNetworkLogo='reference-logo.png';").replace("import logo from '../assets/workspace-logo.png';","const logo='reference-logo.png';");for(const file of ['WorkspaceUI.jsx','NetworkVisual.jsx','ActivityPanel.jsx','CommunityRegistration.jsx'])if(source.includes(`'./${file}'`))source=source.replace(`'./${file}'`,JSON.stringify(await jsx(file)));source=source.replace(/(['"])(\.\/[^'"]+\.js)\1/g,(_,q,path)=>JSON.stringify(new URL('../src/'+path.slice(2),import.meta.url).href));const{code}=await transformWithOxc(source,name,{jsx:{runtime:'automatic'}});return`data:text/javascript;base64,${Buffer.from(code.replace(/(['"])(react(?:\/jsx-runtime)?)\1/g,(_,q,p)=>JSON.stringify(import.meta.resolve(p)))).toString('base64')}`}
async function frame(){return import(await jsx('NodeNetworkPanelFrame.jsx'))}
test('reference task navigation uses only supported areas and keeps native children',async()=>{const{NodeNetworkPanelFrame,NODE_NETWORK_SECTIONS}=await frame();assert.deepEqual(NODE_NETWORK_SECTIONS.map(v=>v.id),['overview','operations','performance','monitoring','logs','updates','security','settings']);for(const section of [...NODE_NETWORK_SECTIONS.map(v=>v.id),'setup']){const html=renderToStaticMarkup(createElement(NodeNetworkPanelFrame,{section,nodeLabel:'Pinned selected target',statusItems:[{label:'Observation network',value:'Canary 99999'}]},createElement('button',{disabled:true},'Exact native action')));for(const text of ['Pinned selected target','Canary 99999','Exact native action','Skip to main content'])assert.ok(html.includes(text));assert.match(html,/disabled=""/);assert.ok(!html.includes('Simulated assets'));assert.ok(!html.includes('data-nav="rewards"'));} });
test('unavailable managed telemetry never inherits public RPC health, zeros or reward fixtures',()=>{const input={permitted:true,target:{kind:'remote'},observation:{loading:false,error:null,data:{canaryRuntime:{finalizedHeight:123,epoch:4}}}};assert.equal(workspaceOverviewState(input).height,123);assert.equal(workspaceOverviewState(input).title,'Waiting for a node update');for(const observation of [{...input.observation,loading:true},{...input.observation,error:'offline'},{}]){const state=workspaceOverviewState({...input,observation});assert.equal(state.height,null);assert.equal(state.epoch,null);assert.equal(state.available,false);}assert.equal(workspaceOverviewState({...input,permitted:false}).height,null);assert.equal(workspaceOverviewState({...input,observation:{data:{canaryRuntime:{finalizedHeight:0,epoch:0}}}}).height,0);});
test('operator overview offers setup without demo amounts or a healthy-target claim',async()=>{const{WorkspaceOverview}=await import(await jsx('WorkspaceOverview.jsx'));const html=renderToStaticMarkup(createElement(WorkspaceOverview,{observation:{},permitted:false,target:null,profile:{name:'Canary',chainId:99999},onNavigate:()=>{},onRefresh:()=>{}}));for(const text of ['nn-welcome','nn-art','nn-stats','nn-metrics','Run your own validator','No block samples to chart','Permission needed'])assert.ok(html.includes(text),text);for(const text of ['99.98','89 SNRG','running smoothly','Simulated assets'])assert.ok(!html.includes(text),text);});
test('reference chart marks only real selected samples, with gaps and keyboard exploration',async()=>{const{WorkspaceLineChart}=await import(await jsx('WorkspaceChart.jsx'));const html=renderToStaticMarkup(createElement(WorkspaceLineChart,{title:'Saved blocks behind',series:[{name:'lag',data:[3,null,0],color:'green'}],labels:['10:00','10:01','10:02']}));assert.ok(html.includes('Saved file observations'));assert.ok(html.includes('Missing values are gaps'));assert.ok(html.includes('Saved blocks behind'));assert.ok(!html.includes('Illustrative'));});
test('design scoping retains original card-body selectors and progressive native workflow',async()=>{const css=await readFile(new URL('../src/reference-design.css',import.meta.url),'utf8');assert.ok(css.includes('.nn-workspace .card-body'));assert.ok(!css.includes('.card-.nn-workspace'));assert.ok(css.includes('@media (max-width: 680px)'));const source=await readFile(new URL('../src/NodeNetwork.jsx',import.meta.url),'utf8');assert.ok(source.includes('Native node operations'));assert.ok(source.includes("open={tab==='Management'||gatewaySelected}"));assert.ok(source.includes('targetScopeCurrent={targetScopeCurrent}'));assert.ok(source.includes('disabled={switchingNetwork}'));assert.ok(source.includes('onChange={e=>selectNetwork(e.target.value)}'));assert.ok(source.includes('Advanced identity and saved evidence'));});

test('setup starts at the machine step without authorizing installation or reporting completion',async()=>{
 const {WorkspaceSetup,WorkspaceMonitoring}=await import(await jsx('WorkspaceTasks.jsx'));
 const profile={id:'synergy-testnet',chainId:9969,name:'Synergy Testnet'};
 const html=renderToStaticMarkup(createElement(WorkspaceSetup,{profile,permitted:true,selectedNetwork:true},
  ...Array.from({length:5},(_,i)=>createElement('button',{key:i,disabled:true},'Preserved native workflow '+i))));
 for(const text of ['wf-layout','wf-rail','wf-main','Setup steps','Changing pages never authorizes an action',
  'Preserved native workflow 0','Preserved native workflow 1','Your machine','Installation','Identity','Registration','Participation','Synergy Testnet','9969'])
   assert.ok(html.includes(text),text);
 assert.equal(html.match(/aria-current="step"/g)?.length,1);
 assert.doesNotMatch(html,/Preserved native workflow [234]|Install and create identity|nn-finished|Registration verified/);
 const monitor=renderToStaticMarkup(createElement(WorkspaceMonitoring,{target:null,permitted:false,onNavigate:()=>{}}));
 for(const text of ['Public reads are off','Catching up','Membership','Active validation','A network connection alone'])assert.ok(monitor.includes(text),text);
 assert.ok(!monitor.includes('Connected'));
});

test('ordinary setup never renders engineering file review; exact authenticated engineering fixture retains optional diagnostics',async()=>{
 const {EngineeringSetupDiagnostics}=await import(await jsx('WorkspaceTasks.jsx'));
 const receipt={version:'0.7.0',releaseSha256:'a'.repeat(64)};
 const n={engineeringNode:{installed:receipt},installedVersions:{node:receipt.version},activationIds:{node:'engineering-'+receipt.releaseSha256}};
 const controls=Object.fromEntries(['software','controls','identity','history'].map(key=>[key,createElement('button',{key},'Engineering file review '+key)]));
 const render=(step,extra={})=>renderToStaticMarkup(createElement(EngineeringSetupDiagnostics,{step,n,native:true,permitted:true,engineeringActivation:receipt,...controls,...extra}));
 for(const step of [0,1,2,3,4]){
  for(const extra of [{native:false},{engineeringActivation:null},{n:{}},{n:{...n,recoverySuspended:true}},{permitted:false},
   {engineeringActivation:{...receipt,releaseSha256:'b'.repeat(64)}},{engineeringActivation:{...receipt,version:'0.8.0'}},
   {n:{...n,activationIds:{node:'source-preview'}}},{n:{...n,installedVersions:{node:'0.8.0'}}}])
   assert.equal(render(step,extra),'');
 }
 assert.match(render(1),/Engineering software diagnostics/);
 assert.match(render(1),/Engineering file review software/);assert.match(render(1),/Engineering file review controls/);
 assert.doesNotMatch(render(1),/Engineering file review identity/);
 assert.match(render(2),/Engineering saved-identity diagnostics/);
 assert.match(render(2),/Engineering file review identity/);assert.match(render(2),/Engineering file review history/);
 assert.equal(render(3),'');
});

test('ordinary community setup still offers the legitimate native installation review without engineering files',async()=>{
 const {CommunityRegistration}=await import(await jsx('CommunityRegistration.jsx'));
 const target={kind:'local'};
 const preview={active:false,preflight_available:true,installed:false,role_root:'/synthetic/selected',release_id:'reviewed-fixture'};
 const base={step:1,target,selectedNetwork:true,permitted:true,go:()=>{}};
 const render=flow=>renderToStaticMarkup(createElement(CommunityRegistration,{...base,flow}));
 const browser=render({native:false,progress:null});
 assert.match(browser,/Open Portal Desktop/);
 assert.doesNotMatch(browser,/Install and create identity|engineering|master folder|provider file/i);
 const ordinary=render({native:true,available:true,destination:target,progress:preview,connected:false,readWallet:false});
 assert.match(ordinary,/Ready to install/);
 assert.match(ordinary,/Install and create identity/);
 assert.match(ordinary,/signed node software/);
 assert.doesNotMatch(ordinary,/engineering|master folder|provider file/i);
});

test('community update alert keeps the private host status separate from service health', async () => {
 const {ValidatorUpdateNotice}=await import(await jsx('ValidatorUpdateAlert.jsx'));
 const notice={validator:'synv1'+'1'.repeat(40), stopped:null, components:[
  {component:'PoSy', installed:'1.0.9', latest:'1.0.10', seconds:86400, expired:false},
 ]};
 const render=(options={})=>renderToStaticMarkup(createElement(ValidatorUpdateNotice,{notice,onUpdates:()=>{},...options}));
 assert.equal(render({notice:null}), '');
 assert.equal(render({notice:null, stale:true}), '');
 const unavailable=render({notice:null, stale:true, onUpdates:null, onRetry:()=>{}});
 assert.match(unavailable, /role="status"/);
 assert.match(unavailable, /Update status unavailable/);
 assert.match(unavailable, /Check again/);
 assert.doesNotMatch(unavailable, /role="alert"|Validator stopped|update required/i);
 assert.match(render(), /role="alert"/);
 assert.match(render(), /Review updates/);
 assert.match(render(), /Installed 1.0.9 · Latest 1.0.10 · 24h left at last check/);
 notice.components[0].seconds=null;
 assert.match(render(), /Time remaining could not be verified/);
 Object.assign(notice.components[0], {seconds:0, expired:true});
 assert.match(render(), /stop has not been confirmed/);
 assert.doesNotMatch(render(), /Validator stopped/);
 notice.stopped=true;
 assert.match(render(), /Validator stopped/);
 assert.doesNotMatch(render({stale:true}), /Validator stopped|deadline reached/);
 assert.match(render({stale:true,onUpdates:null,onRetry:()=>{}}), /Check again/);
});
