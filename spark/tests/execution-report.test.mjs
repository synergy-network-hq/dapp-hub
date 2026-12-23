import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import test from 'node:test';
import init, {compileSynq} from '../../forge-projects/src/lib/ide/generated/synq_compiler.js';
import {digest, launchPlan, tokenConstructor} from '../src/model.js';
import {executionReportLimit, inspectSparkExecution} from '../src/execution-report.js';

await init({module_or_path: await readFile(new URL('../../forge-projects/assets/compiler/synq_compiler_bg.wasm', import.meta.url))});
const scope = 'isolated-local-constructor';
const input = {name: 'Fixture', symbol: 'FIX', summary: 'A launch plan for a test token', supply: '1000', raise: '1.000000001', lock: 180};
const plan = {totalSupply: '1000', symbol: 'FIX', name: 'Fixture', chainId: 9969, kind: 'spark-launch-plan'};

async function fixture(boundPlan = null) {
 const contract = boundPlan ? 'SparkLaunchToken' : 'SparkLaunchRegistry';
 const source = await readFile(new URL(`../contracts/${contract}.synq`, import.meta.url), 'utf8');
 const compiled = compileSynq(source);
 assert.equal(compiled.ok, true);
 const artifact = compiled.artifacts;
 const args = boundPlan ? tokenConstructor(boundPlan, 9, '01'.repeat(2592)).arguments : [];
 const binding = {source, artifact, constructorArgs: args, testCaller: 'synw1pqwglyfjynrxt7ms9nvggntav6x3lx9c2l4r', plan: boundPlan};
 const bindingContent = JSON.stringify(binding);
 const artifactContent = JSON.stringify(artifact);
 const planContent = boundPlan ? JSON.stringify(boundPlan) : null;
 return {
  schemaVersion: 1, kind: 'spark-local-execution-report', scope, signature: 'unsigned-local-observation',
  networkSubmitted: false, walletAuthenticated: false,
  binding, bindingContent, bindingSha256: await digest(bindingContent),
  artifactContent, artifactSha256: await digest(artifactContent), sourceSha256: await digest(source),
  planContent, planSha256: planContent ? await digest(planContent) : null, workerSha256: 'a'.repeat(64),
  result: {scope, status: 'Succeeded', networkSubmitted: false, walletAuthenticated: false, callValueNwei: '0', gasLimit: 1_000_000},
 };
}

async function serialize(record) {
 const reordered = Object.fromEntries(Object.entries(record).reverse());
 const hashContent = JSON.stringify(reordered);
 return JSON.stringify({record, hashContent, sha256: await digest(hashContent)});
}

test('accepts the preserved unsigned report format with real compiled registry artifacts', async () => {
 const record = await fixture();
 const {artifact} = record.binding;
 artifact.manifest = Object.fromEntries(Object.entries(artifact.manifest).reverse());
 artifact.abi = Object.fromEntries(Object.entries(artifact.abi).reverse());
 const reviewed = await inspectSparkExecution(await serialize(record));
 assert.deepEqual(reviewed, {
  contentMatches: true, status: 'Succeeded', testCaller: record.binding.testCaller,
  sourceSha256: record.sourceSha256, planBound: false, originAuthenticated: false, networkSubmitted: false,
 });
});

test('binds reordered v1 plan objects to the exact token constructor arguments', async () => {
 const record = await fixture(plan);
 record.binding.plan = Object.fromEntries(Object.entries(plan).reverse());
 assert.equal((await inspectSparkExecution(await serialize(record))).planBound, true);
 record.binding.constructorArgs[3] = '1000';
 record.bindingContent = JSON.stringify(record.binding);
 record.bindingSha256 = await digest(record.bindingContent);
 await assert.rejects(() => serialize(record).then(inspectSparkExecution), /constructor arguments/);
});

test('rehashed 9969 report wrappers cannot hide a changed compiler artifact', async () => {
 const original = await fixture();
 for (const alter of [
  artifact => { artifact.bytecodeHex = artifact.bytecodeHex.slice(0, -1) + (artifact.bytecodeHex.endsWith('0') ? '1' : '0'); },
  artifact => { artifact.abi.contract = 'Replaced'; },
  artifact => { artifact.manifest.security_policy = 'other'; },
  artifact => { artifact.manifest.required_chain_id = 1266; },
  artifact => { artifact.hashes.storageSchema = 'b'.repeat(64); },
 ]) {
  const record = structuredClone(original);
  alter(record.binding.artifact);
  record.artifactContent = JSON.stringify(record.binding.artifact);
  record.artifactSha256 = await digest(record.artifactContent);
  record.bindingContent = JSON.stringify(record.binding);
  record.bindingSha256 = await digest(record.bindingContent);
  await assert.rejects(() => serialize(record).then(inspectSparkExecution), /compiler artifact/);
 }
});

test('rejects rehashed outer records with altered digests, scope, or execution flags', async () => {
 const record = await fixture();
 for (const change of [
  {bindingContent: '{}'}, {artifactContent: '{}'}, {sourceSha256: '0'.repeat(64)}, {networkSubmitted: true},
  {walletAuthenticated: true}, {planSha256: '0'.repeat(64)}, {result: {...record.result, callValueNwei: '1'}},
 ]) await assert.rejects(() => serialize({...record, ...change}).then(inspectSparkExecution));
 await assert.rejects(() => inspectSparkExecution('{invalid'), /unreadable JSON/);
 await assert.rejects(() => inspectSparkExecution('é'.repeat(executionReportLimit / 2 + 1)), /exceeds 2 MB/);
});

test('a new plan and token compiler target 9969, with historical drafts preserved for reading only', async t => {
 const {readPlans, savePlan} = await import('../src/plans.js');
 const fresh = launchPlan(input);
 assert.equal(fresh.chainId, 9969);
 assert.equal(fresh.raiseGoalNwei,'1000000001');
 const record = await fixture(fresh);
 assert.equal(record.binding.artifact.manifest.required_chain_id, fresh.chainId);
 assert.equal((await inspectSparkExecution(await serialize(record))).planBound, true);
 const historical = {...fresh, chainId:1266};
 assert.throws(() => tokenConstructor(historical, 9, '01'.repeat(2592)), /9969/);
 const row = {id:'previous',createdAt:'2025-01-01T00:00:00Z',plan:historical,sha256:await digest(historical)};
 let stored = JSON.stringify([row]);
 const previous = Object.getOwnPropertyDescriptor(globalThis,'localStorage');
 t.after(() => {
  if(previous) Object.defineProperty(globalThis, 'localStorage', previous);
  else delete globalThis.localStorage;
 });
 Object.defineProperty(globalThis,'localStorage',{configurable:true,value:{
  getItem:()=>stored, setItem:(_key, value)=>{stored=value;},
 }});
 const prior = readPlans();
 assert.deepEqual(prior.rows,[row]);
 await savePlan(input, prior.raw);
 const {rows} = readPlans();
 assert.equal(rows[0].plan.chainId,9969);
 assert.deepEqual(rows[1],row);
});

test('even rehashed local reports cannot pair a 1266 plan with the 9969 compiler', async () => {
 const record = await fixture(plan);
 record.binding.plan = {...plan, chainId:1266};
 record.planContent = JSON.stringify(record.binding.plan);
 record.planSha256 = await digest(record.planContent);
 record.bindingContent = JSON.stringify(record.binding);
 record.bindingSha256 = await digest(record.bindingContent);
 await assert.rejects(() => serialize(record).then(inspectSparkExecution), /different chains/);
});
