import test from 'node:test';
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
