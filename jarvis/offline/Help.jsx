import {useState} from 'react';
import {answer} from './answer.js';

export function JarvisHelp({app}){
  const [open,setOpen]=useState(false);
  const [history,setHistory]=useState([]);
  const [question,setQuestion]=useState('');
  function close(){setHistory([]);setQuestion('');setOpen(false)}
  function ask(event){
    event.preventDefault();
    const user=question.trim();
    if(!user)return;
    setHistory([...history,{user,text:answer(app,user,history)}].slice(-20));
    setQuestion('');
  }
  return <section aria-label="Jarvis offline help">
    <button type="button" aria-expanded={open} onClick={open?close:()=>setOpen(true)}>
      {open?'Close and clear Jarvis':'Ask Jarvis'}
    </button>
    {open&&<>
      <p>Offline help for {app}. I cannot see your account, check live status or perform actions. Leave out keys, recovery phrases and credentials.</p>
      <div role="log" style={{overflowWrap:'anywhere',whiteSpace:'pre-wrap'}}>
        {history.map(({user,text},i)=><div key={i}><p><strong>You</strong> {user}</p><p><strong>Jarvis</strong> {text}</p></div>)}
      </div>
      <form onSubmit={ask}>
        <label>Ask Jarvis <input autoComplete="off" maxLength={1500} value={question} onChange={e=>setQuestion(e.target.value)}/></label>
        <button disabled={!question.trim()}>Ask</button>
      </form>
    </>}
  </section>;
}
