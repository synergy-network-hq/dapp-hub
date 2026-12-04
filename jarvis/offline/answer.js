import {walletActionRequest,readOnlyWalletNotice} from './wallet-authority.js';
import {profile} from './guidance.js';
import {nodeInstallHelp} from './node-install-help.js';
import {jokeReply} from './jokes.js';

const topics = {
  atlas: [
    [/receipt|failed|transaction|transfer/i, 'Match the network and transaction hash. Check execution status before interpreting events. Compare the emitting token contract, decimals, sender and recipient. A failed execution can still cost gas.'],
    [/height|sync|missing|delay/i, 'Compare the indexed height and observation time with the selected network. A missing indexed record can mean indexing delay. Check the source receipt before retrying.'],
  ],
  wallet: [
    [/balance|missing|network/i, 'Check the connected address, selected network and token contract. Refresh Assets and compare the latest confirmed transfer. Check Wallet permissions if the account is unavailable.'],
    [/fee|gas|pending|send/i, 'Review the exact recipient, asset and amount. Allow for fees in the network’s native asset. If already submitted, check the transaction in Atlas before trying again.'],
  ],
  keystone: [
    [/quorum|vote|voting/i, 'Check the current proposal revision, eligibility snapshot, voting period and quorum rule. Compare recorded participation to the required threshold. A majority alone may be insufficient.'],
    [/execute|passed|execution/i, 'Check the final result, execution delay and action receipt separately. A passing result alone does not confirm a treasury transfer or parameter change.'],
  ],
  nodenetwork: [
    [/sync|height|peer/i, 'Compare two recent heights, peer count and the selected network. Check the latest non-sensitive status line in Management before restarting.'],
  ],
};
const observationQuestions = {
  atlas: /\b(height|validators?|selected (?:record|block|transaction)|this (?:block|transaction)|network status)\b/i,
  nodenetwork: /\b(nodenetwork status|node status|network status|chain status|peers?|height|ready|sync status|observation|is .+ syncing)\b/i,
  keystone: /\b(active proposals|selected proposal|this proposal|voting (?:deadline|window)|when does .+ (?:close|end))\b/i,
  wallet: /\b(selected network|which network|connected|this tab)\b/i,
};

export function answer(app,text,history=[],summary){
  if(!Object.hasOwn(topics,app))throw Error('Unsupported application');
  if(walletActionRequest(text))return readOnlyWalletNotice;
  const joke=jokeReply(text,history);
  if(joke)return joke;
  const pageQuestion = /^(?:explain|summari[sz]e) (?:this|the current) (?:view|page|widget)[.!?]*$/i.test(text.trim());
  if(summary && pageQuestion) return summary;
  if(app==='nodenetwork'){
    const help=nodeInstallHelp(text,history);
    if(help)return help;
  }
  if(summary && observationQuestions[app].test(text)) return summary;
  const match=topics[app].find(([pattern])=>pattern.test(text));
  if(match)return match[1];
  const guide=app==='nodenetwork'?'Tell me which installation step stopped or ask about sync and peers.':profile(app,'/').guide;
  return 'I can give local guidance only. '+guide;
}
