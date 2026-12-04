import {useState} from 'react';
import {answer} from './answer.js';

export function JarvisHelp({app, summary}) {
  const [open, setOpen] = useState(false);
  const [history, setHistory] = useState([]);
  const [question, setQuestion] = useState('');

  function close() {
    setHistory([]);
    setQuestion('');
    setOpen(false);
  }

  function ask(user) {
    if (!user) return;
    const text = answer(app, user, history, summary);
    setHistory([...history, {user, text}].slice(-20));
  }

  function submit(event) {
    event.preventDefault();
    ask(question.trim());
    setQuestion('');
  }

  return <section aria-label="Jarvis offline help">
    <button type="button" aria-expanded={open} onClick={open ? close : () => setOpen(true)}>
      <picture aria-hidden="true"><source media="(prefers-reduced-motion: no-preference)" srcSet={new URL("./robot/motion.webp",import.meta.url).href} /><img alt="" width="56" height="74" style={{verticalAlign:"middle",objectFit:"contain"}} src={new URL("./robot/still.png",import.meta.url).href} /></picture>{open ? 'Close and clear Jarvis' : 'Ask Jarvis'}
    </button>
    {open && <>
      <p>Jarvis uses page information and offline guidance. Refresh the app before asking for updated readings. Leave out keys, recovery phrases and credentials.</p>
      <details><summary>Continue with Horizon</summary>
        <p>For model reasoning, open <code>https://horizon.synergy-network.io/jarvis</code> in your browser and enter the question you want to share. This panel sends nothing. Sponsored availability depends on Horizon.</p>
      </details>
      {summary && <button type="button" onClick={() => ask('Explain this view')}>Explain this view</button>}
      <div role="log" style={{overflowWrap:'anywhere', whiteSpace:'pre-wrap'}}>
        {history.map(({user, text}, index) => <div key={index}><p><strong>You</strong> {user}</p><p><strong>Jarvis</strong> {text}</p></div>)}
      </div>
      <form onSubmit={submit}>
        <label>Ask Jarvis <input autoComplete="off" maxLength={1500} value={question} onChange={event => setQuestion(event.target.value)}/></label>
        <button disabled={!question.trim()}>Ask</button>
      </form>
    </>}
  </section>;
}
