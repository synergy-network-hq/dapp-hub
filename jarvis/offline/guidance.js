const horizonOffer='For model reasoning, open https://horizon.synergy-network.io/jarvis separately. This offline panel sends nothing.';
// Only public page names select guidance. Never inspect host forms or wallet state.
const profiles={
  spark:['Spark','Choose Social to share a post, Create to prepare media, Launch to review an asset, Marketplace to inspect listings or Arcade to play. Check whether the selected activity is practice before using a wallet.'],
  social:['Spark Social','Review your audience, attachments and rights before posting. A shared copy can survive deletion. Keep private account and recovery details out of posts.'],
  create:['Spark Create','Start with a brief and material you have permission to use. Preview the result and check attribution before sharing. Creating a draft does not publish it.'],
  launch:['Spark Launch','Check the network, creator, supply, decimals and recipient allocations. Issuance, sale, liquidity and listing need separate reviews. A prepared draft does not establish that a contribution round is open.'],
  marketplace:['Spark Marketplace','Match the collection and token identifier to the listing. Check ownership, payment asset, total fees and approval scope before opening a wallet review.'],
  arcade:['Spark Arcade','Check the game rules and whether the balance is marked practice. Practice scores and credits cannot establish a wallet payout.'],
  escrow:['Escrow','Match the parties, asset, amount, deadline and release conditions. Check each funding record before retrying. Use the deal’s own review for its current status. Practice balances do not represent settled funds.'],
  keystone:['Keystone','Read the current proposal and amendments. Compare the exact action, budget, voting window, quorum and execution conditions. Passing a vote does not establish execution.'],
  vault:['Vault','Review the record, intended recipients, permissions and expiry. Check the exact material before approving a signature. This sandbox cannot establish live storage, custody or revocation.'],
  quest:['Quest','Check the selected mode, entry rules, scoring and reward conditions in the arena. Demo standings and rewards do not establish an on-chain result.'],
  prism:['Prism','Choose your canvas and tools, keep the original work, and review dimensions, attribution and permissions before exporting or sharing. This studio is a demo.'],
  wallet:['Wallet','Confirm the selected account and chain. Compare the recipient, asset, exact amount and fee with the wallet review. For a pending transfer, check the public transaction identifier before retrying. Never paste a recovery phrase or signing key.'],
  atlas:['Atlas','Check the network, height, block hash and observation time. Compare transaction execution with the receipt and check indexing delay before relying on the displayed state.'],
};
export function profile(host,path){
  if(!['spark','escrow','keystone','vault','quest','prism','wallet','atlas'].includes(host))throw Error('Unknown Jarvis host');
  const page=path.split('/').filter(Boolean).find(part=>/^(social(?:-tasks)?|create|launch|marketplace|arcade)(\.html)?$/.test(part));
  const key=host==='spark' && page?page.replace(/(?:-tasks)?(\.html)?$/,''):host;
  const [name,guide]=profiles[key];
  const boundaries='I can explain this page and public records. I cannot read your account, see private form entries, approve a request or move funds here. Use the app’s own review for current details.';
  return {name,guide,reply(message){
    if(/^page help:\s*limits[.!?]*$/i.test(message.trim()))return boundaries;
    if(/^(?:page help:|what can i do (?:here|on this page)|how (?:do i|can i) (?:use|get started)|explain this page)/i.test(message.trim()))return guide;
    return horizonOffer;
  }};
}
