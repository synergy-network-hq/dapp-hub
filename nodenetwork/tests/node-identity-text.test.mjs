import assert from 'node:assert/strict';
import test from 'node:test';
import {validatorIdentityText, sameValidatorIdentity} from '../src/node-identity-text.js';
import {validatorLookupPath, validatorLookupObservation} from '../src/validator-lookup.js';
import {validatorActiveListing} from '../src/validator-active-list.js';
import {validatorBlockRows} from '../src/validator-blocks.js';

const first = 'synv1.2.'+'A'.repeat(64);
const other = 'synv1.2.'+'a'+'A'.repeat(63);
const detail = address => ({validator:{address}, profileEvidence:{validator:true}, setupStatus:'active_consensus'});
const compact = 'synv1ABaBaBaBABabABabAbAbABAbABabababaBaBABaB';
test('compact Class I lookup preserves EIP-55 text and rejects noncanonical aliases', () => {
 assert.equal(validatorIdentityText(compact, {allowHistorical:false}), compact);
 assert.equal(validatorLookupPath(compact), 'validators/' + compact);
 assert.equal(validatorLookupObservation(detail(compact), compact).address, compact);
 for (const value of [compact.toLowerCase(), compact.toUpperCase(), compact.replace('synv1','synv2'),
  compact.slice(0,-1), compact+'0', ' '+compact, compact+'\n', first]) {
  assert.throws(() => validatorIdentityText(value, {allowHistorical:false}));
  if (value !== first) assert.throws(() => validatorLookupPath(value));
  assert.equal(sameValidatorIdentity(value, compact), false);
  assert.throws(() => validatorLookupObservation(detail(value), compact), /mismatched/);
  assert.throws(() => validatorActiveListing([{address:value, status:'Active'}], compact), /unsupported/);
 }
});
test('complete typed validator and block observations are not cut off at a page boundary', () => {
 const rows = Array.from({length:513}, (_, i) => ({address:'synv1'+String(i).padStart(40,'0'), status:'Active'}));
 assert.equal(validatorActiveListing(rows, rows[512].address).listed, true);
 const blocks = Array.from({length:51}, (_, i) => ({number:String(i), validator_address:compact,
  hash:i===0?'aBc':i===1?'AbC':String(i), timestamp:'2026-11-28T00:00:00Z'}));
 assert.equal(validatorBlockRows(blocks, compact).length, 51);
 assert.equal(validatorBlockRows([...blocks, blocks[0]], compact), null);
});
test('R1 class I text and lookup preserve all 64 case-sensitive payload characters', () => {
 assert.equal(first.length,72);
 assert.equal(validatorIdentityText(first),first);
 assert.equal(validatorLookupPath(first),'validators/'+first);
 assert.equal(validatorLookupObservation(detail(first),first).address,first);
 assert.equal(sameValidatorIdentity(other,first),false);
 assert.throws(()=>validatorLookupObservation(detail(other),first),/mismatched/);
});
test('R1 rejects alternate class/version, truncation, padding, whitespace and Unicode', () => {
 for (const value of [
  first.replace('synv1','synv2'),'synv1'+'ab'.repeat(48),first.slice(0,-1),first+'=',
  ' '+first, first+'\n', first.replace('A','Ａ'),first.replace('synv1','SYNV1'),
 ]) assert.throws(()=>validatorIdentityText(value));
 assert.throws(()=>validatorIdentityText('synv'+'a'.repeat(34),{allowHistorical:false}));
});
test('active listings distinguish case-sensitive identities and reject mixed legacy rows', () => {
 const row=address=>({address,status:'Active'});
 assert.equal(validatorActiveListing([row(first),row(other)],first).count,2);
 assert.equal(validatorActiveListing([row(other)],first).listed,false);
 assert.throws(()=>validatorActiveListing([row(first),row(first)],first),/unsupported/);
 assert.throws(()=>validatorActiveListing([row('synv'+'a'.repeat(34))],first),/unsupported/);
});
test('indexed block attribution and identifiers remain exact for R1 selectors', () => {
 const block={number:'1',hash:'AbC',validator_address:first,timestamp:'2026-11-28T00:00:00Z'};
 assert.equal(validatorBlockRows([block],first)[0].hash,'AbC');
 assert.equal(validatorBlockRows([{...block,validator_address:other}],first),null);
 assert.equal(validatorBlockRows([block,{...block,number:'2',hash:'abc'}],first).length,2);
});
