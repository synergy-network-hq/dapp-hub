import assert from 'node:assert/strict';
import test from 'node:test';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {CommunityBondFunding} from '../src/community-bond-funding.js';

const owner = 'synw5AEDA56215b167893e80B4fE645BA6d5Bab767DE';
const validator = 'synv1ABaBaBaBABabABabAbAbABAbABabababaBaBABaB';
const network = {
 chain_id:'9969',
 network_incarnation_commitment:{algorithm:'SHA3-512',encoding:'lowercase-hex',value:'11'.repeat(64)},
 genesis_commitment:{profile:{name:'SYNERGY-GENESIS-R1',revision:7},algorithm:'SHA3-384',encoding:'lowercase-hex',value:'22'.repeat(48)},
 activated_profiles:{profile:{name:'SYNTHETIC-PROFILES',revision:1},algorithm:'SHA3-512',encoding:'lowercase-hex',value:'33'.repeat(64)},
 identity_profile:{name:'APQE-NATIVE-ID',revision:1},presentation_version:2,
};
const intent = {network,sender:owner,operation:'stake_position_create',sponsor:null,max_fee_nwei:'3',
 args:{kind:0,validator,amount_nwei:'50000000000000'}};
const render = (freeNwei, changes={}, context={}) => renderToStaticMarkup(createElement(CommunityBondFunding,
 {network,owner,validator,freeNwei,intent:{...intent,...changes},...context}));

test('1.3892 displays an exact one-nWei own bond deficit and the separate fee reserve', () => {
 const html = render('49999999999999', {}, {delegatedNwei:'99999999999999',reservedNwei:'50000000000000'});
 assert.match(html, /Own principal 50,000 tSNRG \(50000000000000 nWei\)/);
 assert.match(html, /Principal shortfall 0.000000001 tSNRG \(1 nWei\)/);
 assert.match(html, /Fee reserve shortfall for this account 0.000000003 tSNRG \(3 nWei\)/);
 assert.match(html, /Funding shortfall 0.000000004 tSNRG \(4 nWei\)/);
 assert.match(html, new RegExp(owner));
 assert.match(html, new RegExp(validator));
});
test('fee-only deficit, full coverage, zero balance and separate fee payer remain distinct', () => {
 assert.match(render('50000000000002'), /Funding shortfall 0.000000001 tSNRG \(1 nWei\)/);
 assert.match(render('50000000000003'), /still requires a finalized lock/);
 assert.match(render('0'), /Funding shortfall 50,000.000000003 tSNRG \(50000000000003 nWei\)/);
 assert.match(render('49999999999999',{sponsor:owner}), /Funding shortfall 0.000000004/);
 assert.match(render('49999999999999',{sponsor:owner.replace('synw','syna')}), /Funding shortfall 0.000000001/);
 assert.match(render('0',{max_fee_nwei:'9007199254740993'}), /9057199254740993 nWei/);
});
test('missing or lossy amounts never become a balance or a zero fee', () => {
 for (const value of [undefined, null, 0, '00', '-1', '1.0', '1\n', (1n<<128n).toString()]) {
  for (const html of [render(value),render('0',{max_fee_nwei:value})]) {
   assert.match(html, /needs the selected principal/);
   assert.doesNotMatch(html, /\d nWei|covers its share/);
  }
 }
 assert.doesNotMatch(render('0',{sponsor:undefined}), /\d nWei/);
});
test('no community amount from delegation, another identity, network or incarnation', () => {
 assert.equal(render('0',{args:{...intent.args,kind:1}}), '');
 assert.equal(render('0',{operation:'validator_register'}), '');
 assert.equal(render('0',{sender:'different'}), '');
 assert.equal(render('0',{args:{...intent.args,validator:'different'}}), '');
 assert.equal(render('0',{network:{...network,chain_id:'1266'}}), '');
 assert.equal(render('0',{network:{...network,network_incarnation_commitment:{...network.network_incarnation_commitment,value:'44'.repeat(64)}}}), '');
});
