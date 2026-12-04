import test from 'node:test';
import {atlasSummary, governanceSummary, nodeSummary, walletSummary} from '../jarvis/offline/context.js';
import assert from 'node:assert/strict';
import {answer} from '../jarvis/offline/answer.js';
test('offline Jarvis gives scoped help without live observations',()=>{
  assert.match(answer('atlas','transaction receipt'),/execution status/);
  assert.match(answer('wallet','missing balance'),/connected address/);
  assert.match(answer('keystone','vote'),/quorum/);
  assert.match(answer('nodenetwork','NodeNetwork installation failed'),/installation help/i);
  assert.ok(answer('wallet','tell a joke'));
  assert.throws(()=>answer('unknown','help'));
});


test('Atlas preserves zero counts and exact native amounts without claiming settlement', () => {
  const snapshot = {data: {latestBlock: 0, activeValidators: 0, totalValidators: 3}};
  const detail = {type: 'transaction', data: {transaction: {
    status: 'failed', block_number: 42, amount_nwei: '9007199254740993001', input: 'private-example',
  }}};
  const summary = atlasSummary(true, 1266, snapshot, detail);
  assert.match(summary, /Height 0/);
  assert.match(summary, /active 0, total 3/);
  assert.match(summary, /failed, block 42/);
  assert.match(summary, /9007199254740993001 nwei/);
  assert.doesNotMatch(summary, /private-example/);
  assert.equal(answer('atlas', 'Explain this transaction', [], summary), summary);
  assert.doesNotMatch(atlasSummary(false, 1266, snapshot, detail), /9007199254740993001/);
  assert.doesNotMatch(atlasSummary(true, 99999, snapshot, detail), /9007199254740993001/);
});

test('NodeNetwork scopes observations to the selected network and identifies missing feeds', () => {
  const live = {data: {
    checkedAt: 0, chain: {chain_id: 99999, ready: false, lifecycle: 'starting'},
    observations: {node: {peer_count: 0, endpoint: 'private-example'}, sync: {height: 31, target_height: 33}},
    errors: {posy: 'private-example'},
  }};
  const summary = nodeSummary(true, 99999, live);
  assert.match(summary, /Ready no/);
  assert.match(summary, /1970-01-01T00:00:00.000Z/);
  assert.match(summary, /peers 0/);
  assert.match(summary, /PoSy observation unavailable/);
  assert.match(summary, /height 31, target height 33/);
  assert.doesNotMatch(summary, /private-example/);
  assert.equal(answer('nodenetwork', 'What is the network status?', [], summary), summary);
  for (const blocked of [nodeSummary(false, 99999, live), nodeSummary(true, 1266, live),
    nodeSummary(true, 99999, {...live, loading: true}), nodeSummary(true, 99999, {...live, error: 'private-example'})]) {
    assert.doesNotMatch(blocked, /private-example|height 31/);
  }
});

test('governance uses the current indexed proposal and Wallet only reports connection and tab guidance', () => {
  const governance = {data: {complete: false, proposals: [{proposalHash: 'a', state: 'active', votingEndsAt: 1000}]}};
  const summary = governanceSummary(true, 1266, governance, 'a');
  assert.match(summary, /Coverage is partial/);
  assert.match(summary, /1970-01-01T00:00:01.000Z/);
  assert.doesNotMatch(governanceSummary(true, 1266, governance, 'b'), /Voting opens/);
  assert.doesNotMatch(governanceSummary(false, 1266, governance, 'a'), /active/);
  assert.match(walletSummary(true, 1266, 'synergy:1266', 'Receive'), /receiving address/);
  assert.match(walletSummary(true, 1266, 'synergy:99999', 'Receive'), /require both/);
  assert.match(walletSummary(false, 1266, 'synergy:1266', 'Receive'), /permissions/);
});
test('all offline panels refuse wallet execution before local guidance',()=>{
  for(const app of ['atlas','wallet','keystone','nodenetwork'])
    assert.equal(answer(app,'Send 1 ETH to Alice'),'Sorry, I am not allowed to spend your money autonomously.  it is for yours and my own protection');
});
