import {useId,useState} from 'react';
import {WorkspaceIcon as Icon} from './WorkspaceUI.jsx';
import {formatCount as fmt,indexIntervals} from './network-activity.js';

function Plot({rows,mode}){
 const [cursor,select]=useState(null);
 const fill=useId().replaceAll(':','');
 const times=mode==='interval', values=times?indexIntervals(rows):rows.map(row=>row.transactions);
 const valid=values.flatMap((v,i)=>v===null?[]:[i]);
 const index=valid.includes(cursor)?cursor:valid.at(-1);
 if(!valid.length)return <p className="nn-no-series">Waiting for consecutive blocks with recorded indexing times.</p>;
 const max=Math.max(1,...values);
 const top=times?Math.ceil(max*2)/2:Math.ceil(max);
 const format=v=>times?v.toFixed(2)+' s':fmt(v);
 const x=i=>32+(rows.length===1?246:492*i/(rows.length-1)), y=v=>111-v/top*94;
 const runs=[];
 valid.forEach(i=>{
  if(!runs.length || runs.at(-1).at(-1)!==i-1 || BigInt(rows[i].height)!==BigInt(rows[i-1].height)+1n)runs.push([]);
  runs.at(-1).push(i);
 });
 function shift(event){
  const step=valid.indexOf(index);
  const position=({ArrowLeft:step-1,ArrowRight:step+1,Home:0,End:valid.length-1})[event.key];
  if(position===undefined)return;
  event.preventDefault();
  select(valid[Math.min(valid.length-1,Math.max(0,position))]);
 }
 const row=rows[index];
 return <>
  <div className="nn-readout" aria-live="polite"><strong>{format(values[index])}</strong><span>Block {fmt(row.height)} {row.indexed!==null && '· '+new Date(row.indexed).toISOString().slice(11,19)+' UTC'}</span></div>
  <div className="nn-plot" role="slider" aria-label={times?'Time between Atlas indexing records':'Transactions per indexed block'}
    tabIndex="0" aria-valuemin={0} aria-valuemax={valid.length-1} aria-valuenow={valid.indexOf(index)}
    aria-valuetext={'Block '+fmt(row.height)+', '+format(values[index])} onKeyDown={shift}
    onPointerMove={e=>{const b=e.currentTarget.getBoundingClientRect(),px=(e.clientX-b.left)/b.width*544;
     select(valid.reduce((best,i)=>Math.abs(x(i)-px)<Math.abs(x(best)-px)?i:best));}}
    onPointerLeave={()=>select(null)} onBlur={()=>select(null)}>
   <svg viewBox="0 0 544 126" preserveAspectRatio="none" aria-hidden="true">
    <defs><linearGradient id={fill} x2="0" y2="1"><stop stopColor="#30e7bc" stopOpacity=".32"/><stop offset="1" stopColor="#30e7bc" stopOpacity=".01"/></linearGradient></defs>
    {[0,.25,.5,.75,1].map(t=><line key={t} x1="32" x2="535" y1={y(top*t)} y2={y(top*t)} stroke="#253446" strokeDasharray={t?'3 4':undefined}/>)}
    {times && runs.map(run=>{
      const path=run.map((i,j)=>(j?'L':'M')+x(i)+' '+y(values[i])).join(' ');
      return <g key={run[0]}><path d={path+' V111 H'+x(run[0])+' Z'} fill={'url(#'+fill+')'}/>
       <path d={path} fill="none" stroke="#4fe8c4" vectorEffect="non-scaling-stroke" strokeWidth="2.5" strokeLinejoin="round" className="nn-draw" pathLength="1"/></g>;
    })}
    {!times && valid.map(i=><line key={i} x1={x(i)} x2={x(i)} y1="111" y2={y(values[i])} stroke="#6bafff" strokeWidth={Math.min(20,340/values.length)} strokeLinecap="round"/>)}
    <line x1={x(index)} y1="8" x2={x(index)} y2="112" stroke="#a6ffeb" opacity=".52" strokeDasharray="3 4"/>
    {valid.map(i=><circle key={i} cx={x(i)} cy={y(values[i])} r={i===index?4.6:2.8} fill={i===index?'#effffd':'#34d2bd'} stroke="#14695e" strokeWidth="1.5"/>)}
   </svg>
   <span className="nn-top-y">{top}</span><span className="nn-bottom-y">0</span>
  </div>
  <div className="nn-axis">{valid.filter((i,j)=>!j||j===valid.length-1||j%Math.ceil(valid.length/4)===0).map(i=>
   <span key={i} style={{left:x(i)/544*100+'%'}}>#{fmt(rows[i].height)}</span>)}</div>
  <p className="nn-caption">{times?'Seconds between entries in Atlas. This measures indexing, not block time.':'Transactions recorded in each indexed block.'}</p>
 </>;
}

export function ActivityPanel({activity,onRefresh,refreshing}){
 const [mode,change]=useState('interval');
 const rows=activity?.data??[];
 return <section className="nn-card nn-blocks" aria-label="Network activity">
  <header><h2>Network activity</h2><div className="nn-tabs">{[['interval','Indexing'],['tx','Transactions']].map(([key,label])=>
   <button type="button" key={key} aria-pressed={mode===key} onClick={()=>change(key)}>{label}</button>)}</div></header>
  {rows.length?<Plot rows={rows} mode={mode}/>:<div className="nn-chart-message" role="status">
   <Icon name="chart" size={28}/><strong>{activity?.loading?'Reading the latest blocks…':'No block samples to chart'}</strong>
   <span>{activity?.error?'Atlas couldn’t return a matching block history. Your setup is still available.':'Select Synergy Testnet and allow public reads to see network activity.'}</span>
   {activity?.error&&<button type="button" onClick={onRefresh} disabled={refreshing}>Try again</button>}
  </div>}
 </section>;
}

export function ValidatorRing({summary}){
 const a=summary?.activeValidators,t=summary?.totalValidators;
 const known=[a,t].every(v=>typeof v==='string' && /^\d+$/.test(v))&&BigInt(t)>0n&&BigInt(a)<=BigInt(t);
 const fraction=known?Number(BigInt(a)*1000n/BigInt(t))/10:null;
 return <section className="nn-card nn-ring"><header><h2>Validators</h2><Icon name="globe" size={19}/></header>
  {known?<><div className="nn-dial"><svg viewBox="0 0 160 160" aria-hidden="true">
   <circle cx="80" cy="80" r="68" stroke="#23364c"/>
   <circle pathLength="100" cx="80" cy="80" r="68" stroke="var(--sea)" strokeDasharray={fraction+' 100'} transform="rotate(-90 80 80)" className="nn-ring-value"/>
   <circle pathLength="100" cx="80" cy="80" r="55" stroke="#526979" strokeWidth="3" strokeDasharray=".2 1.8"/>
   </svg><div><strong>{fmt(a)}</strong><span>of {fmt(t)} active</span></div></div>
   <p className="nn-caption">Atlas · Block {fmt(summary.latestBlock)}</p></>:<div className="nn-chart-message"><Icon name="globe" size={26}/>Atlas has no current validator count for this network.</div>}
 </section>;
}
