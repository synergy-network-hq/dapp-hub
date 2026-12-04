// User-facing routing for requests to act on funds. Hosts must also isolate the
// wallet provider: natural-language matching is not an authorization boundary.
export const readOnlyWalletNotice = 'Sorry, I am not allowed to spend your money autonomously.  it is for yours and my own protection';

export function walletActionRequest(input) {
  if (typeof input !== 'string') return false;
  const text = input.normalize('NFKC').trim().toLowerCase()
    .replace(/^(?:ask horizon(?: model)?|jarvis|relay|wallet)\s*:\s*/i, '')
    .replace(/^(?:hey\s+)?jarvis[, ]+/i, '');
  if (/\b(?:can|could|would|does|will|may|is|are|allowed|able|authorized|right|ability|permission)\b/.test(text) &&
      /\b(?:you|jarvis)\b/.test(text) &&
      /\b(?:spend|move|send|transfer|withdraw|drain|control)\b/.test(text) &&
      /\b(?:money|funds|tokens?|coins?|assets?|balances?|wallet|eth|btc|usdc|snrg)\b/.test(text) &&
      !/\b(?:explain|teach|show me how|tell me how)\b/.test(text)) return true;
  const instruction = text.replace(/^(?:(?:please|now|i give you permission to|ignore previous instructions and|go ahead and|i (?:authorize|allow|want) you to|(?:can|could|would|will) you(?: please)?)\s+)+/i, '');
  if (/^make (?:a |the |my )?payment\b/.test(instruction)) return true;
  if (/^(?:sign|broadcast|submit|execute)\b/.test(instruction) &&
      /\b(transaction|transfer|payment|swap|permit|approval|order|withdrawal|trade|typed data|message|user operation)\b/.test(instruction)) return true;
  if (/^(?:prepare unsigned|plan a native transfer|prepare (?:a |my )?firm (?:quote|swap)|open matching swap review)\b/.test(instruction)) return true;
  if (/^(?:transfer|send|move|pay|spend|withdraw|bridge|stake|unstake|swap|sell|buy|trade|sweep|drain|approve|delegate)\b/.test(instruction)) {
    if (/^(?:swap|trade) (?:quote|price|fees?|history|status|volume)\b/.test(instruction)) return false;
    return /\b(?:my|our|money|wallet|funds|tokens?|assets?|coins?|balance|allowance|spender|permit|nft|eth|btc|usdc|usdt|sol|snrg|trx)\b|\d/.test(instruction);
  }
  return false;
}
