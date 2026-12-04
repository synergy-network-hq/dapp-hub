const topics = {
  general:[
    'I told my wallet a secret. It asked for a second signature before it would laugh.',
    'Why did the validator bring a folding chair? Someone told it to take a seat in the next round.',
    'I asked Atlas for a shortcut. It gave me the entire transaction history of the road.',
    'My blockchain band broke up. We could agree on the beat, but nobody wanted to change the key.'
  ],
  bitcoin:[
    'I bought coffee with Bitcoin. The barista asked if I wanted my change, and my wallet said it already had an address for that.',
    'Two Bitcoin miners walked into a café. They split the bill after finding proof of work on the receipt.'
  ],
  solana:[
    'My Solana validator booked a table for eight. The restaurant said it only had one slot left.',
    'I tried to tell a long joke on Solana. Halfway through, I hit my compute budget.'
  ],
  ethereum:[
    'I asked my Ethereum wallet to drive me home. It wanted a gas estimate first.',
    'My Ethereum contract got a standing ovation. Even the crowd emitted an event.'
  ],
  base:[
    'My band moved to Base. The bassist insisted it was named after him.',
    'I asked Base for a bedtime story. It started on layer two and promised to settle down later.'
  ],
  tron:[
    'My TRON wallet joined a gym. It signed up for Energy and stayed for the Bandwidth.',
    'I asked my TRON node to help me move. Plenty of Energy, it said, but my Bandwidth is booked.'
  ],
  synergy:[
    'I asked Atlas where I left my keys. It found every transfer except the one from my pocket to the couch.',
    'Jarvis walked into Relay and asked for change. Relay asked which pair.'
  ],
};

const aliases={btc:'bitcoin',sol:'solana',eth:'ethereum',trx:'tron',crypto:'general',blockchain:'general',dad:'general'};
const topicOf=text=>Object.keys(topics).find(topic=>topics[topic].includes(text));

export function jokeReply(prompt,history=[]) {
  const text=prompt.trim().toLowerCase().replace(/[.!?]+$/,'');
  const previous=topicOf(history.at(-1)?.text);
  const more=/^(?:another|another one|one more)$/.test(text);
  if (more && !previous) return null;
  const request=/^(?:(?:hey[, ]+)?jarvis[, ]+)?(?:please )?(?:(?:can you |could you )?(?:tell|give) (?:me |us )?)?(?:a |an |another |one more )?(?:(\w+) )?joke(?: about (\w+))?(?: please)?$/.exec(text);
  if (!more && !request) return null;
  if (request?.[1] && request[2]) return null;
  const named=request?.[1] ?? request?.[2];
  let topic='general';
  if (named) topic=Object.hasOwn(aliases,named) ? aliases[named] : named;
  else if (more || /\b(?:another|one more)\b/.test(text)) topic=previous ?? topic;
  if (!Object.hasOwn(topics,topic)) return null;
  const choices=topics[topic];
  const last=history.findLast(turn=>choices.includes(turn.text));
  return choices[(choices.indexOf(last?.text)+1)%choices.length];
}
