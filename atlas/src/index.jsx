import {readSelectedRecord} from './selected-network.js';
import {atlasSummary} from "../../jarvis/offline/context.js";
import {JarvisHelp} from "../../jarvis/offline/Help.jsx";
import {useState,useEffect,useRef} from "react";
import {useNative,atlas,rpc,openExternal,openWallet,snrg,GOVERNANCE,DAO_RESERVE,Card,Resource,useResource,useAction,ErrorMessage,Table,Detail,short,Copy,submittedTransactionHash} from "@synergy-network/portal-native/dapp-sdk";
export function AtlasApp(){
 const n = useNative();
 const permitted = n.permit('atlas', 'readNetwork');
 const scope = JSON.stringify([n.endpointId, n.endpoint.rpc, n.endpoint.chainId, permitted]);
 if (Number(n.endpoint.chainId) === 9969) return <SelectedNetwork key={scope} permitted={permitted}/>;
 if (Number(n.endpoint.chainId) !== 1266) return <p>Atlas has no data source for this network.</p>;
 return <Application key={scope} permitted={permitted}/>;
}
function SelectedNetwork({permitted}) {
 const n = useNative();
 const [query, setQuery] = useState('');
 const [lookup, setLookup] = useState('');
 useEffect(() => {
   const load = event => {
     const incoming = event?.detail || localStorage.getItem('portal-native-v1:atlasLookup');
     if (!incoming) return;
     const value = String(incoming).replace(/^"|"$/g, '').trim();
     setQuery(value);
     setLookup(value);
     localStorage.removeItem('portal-native-v1:atlasLookup');
   };
   load();
   window.addEventListener('portal-atlas-lookup', load);
   return () => window.removeEventListener('portal-atlas-lookup', load);
 }, []);
 const value = useResource(signal => {
   if (!permitted) throw Error('Allow Atlas network access in Security.');
   return readSelectedRecord(atlas, n.endpoint, lookup, signal);
 }, lookup);
 if (!permitted) return <p>Allow Atlas network access in Security.</p>;
 return <Card title="Chain 9969 lookup">
   <p>Official Atlas index · Chain 9969</p>
   <form className="native-search" onSubmit={event => {
     event.preventDefault();
     if (query.trim() === lookup) value.reload();
     else setLookup(query.trim());
   }}>
     <input aria-label="Block height or native transaction ID" placeholder="Block height or native transaction ID" value={query} onChange={event => setQuery(event.target.value)}/>
     <button>Look up</button>
   </form>
   <ErrorMessage error={value.error}/>
   {value.loading ? <p>Reading selected endpoint…</p> : !value.error && (value.data ? <Detail data={value.data}/> : <p>No matching indexed record was returned.</p>)}
 </Card>;
}
function Application({permitted}){
 const n=useNative(),[tab,setTab]=useState('blocks'),[page,setPage]=useState(1),[query,setQuery]=useState(''),[lookup,setLookup]=useState(''),[detail,setDetail]=useState(null);const action=useAction();
 const selection = useRef(0);
 function clearSelection() {
   selection.current++;
   setDetail(null);
 }
 useEffect(()=>{const load=e=>{const value=e?.detail||localStorage.getItem('portal-native-v1:atlasLookup');if(value){clearSelection();setQuery(String(value).replace(/^\"|\"$/g,''));setLookup(String(value).replace(/^\"|\"$/g,''));localStorage.removeItem('portal-native-v1:atlasLookup');}};load();window.addEventListener('portal-atlas-lookup',load);return()=>window.removeEventListener('portal-atlas-lookup',load);},[]);
 const value=useResource(signal=>{if(!n.permit('atlas','readNetwork'))throw new Error('Atlas network access is revoked in Security.');if(Number(n.endpoint.chainId)!==1266)throw new Error('Atlas is indexed for chain 1266; switch back to Testnet.');return atlas(lookup?`search?q=${encodeURIComponent(lookup)}`:`${tab}?page=${page}&limit=20`,{signal});},`${tab}:${page}:${lookup}:${n.endpointId}:${n.permit('atlas','readNetwork')}`);
 const select=async row=>{clearSelection();const request=selection.current;const rawType=lookup?row.type:tab==='blocks'?'block':tab==='txs'?'transaction':tab==='validators'?'validator':tab==='contracts'?'contract':tab==='network/accounts'?'account':tab.slice(0,-1);const type=({tx:'transaction',address:'account',accounts:'account',blocks:'block'}[rawType]||rawType);const key=lookup?row.id:row.number??row.hash??row.address;const path=type==='block'?`blocks/${key}?includeTx=true`:type==='transaction'?`txs/${key}`:type==='account'?`address/${key}`:type==='validator'?`validators/${key}`:null;const result=await action.run(()=>{if(!n.permit('atlas','readNetwork'))throw new Error('Atlas access is revoked.');return path?atlas(path):Promise.resolve(row);});if(result && request===selection.current)setDetail({type,key,data:result});};
 const rows=value.data?.items||value.data?.accounts||[];
 const summary = atlasSummary(permitted, n.endpoint.chainId, n.snapshot, detail);
 return <div><JarvisHelp app="atlas" key={n.endpointId + ':' + n.endpoint.chainId + ':' + permitted} summary={summary}/>
 <div className="native-actions"><p className="native-source">Live Atlas · {n.endpoint.name}</p><button onClick={()=>action.run(()=>{if(!n.permit('atlas','externalLinks'))throw new Error('External links are revoked.');return openExternal('https://atlas.synergy-network.io');})}>Open Atlas website</button><button onClick={value.reload}>Refresh</button></div><form className="native-search" onSubmit={e=>{e.preventDefault();setLookup(query.trim());clearSelection();}}><input aria-label="Search Atlas" placeholder="Block, transaction, validator, contract or address" value={query} onChange={e=>setQuery(e.target.value)}/><button>Search network</button></form><div className="native-tabs">{[['blocks','Blocks'],['txs','Transactions'],['network/accounts','Accounts'],['validators','Validators'],['contracts','Contracts'],['tokens','Tokens']].map(([id,label])=><button key={id} aria-pressed={tab===id&&!lookup} onClick={()=>{setTab(id);setLookup('');setPage(1);clearSelection();}}>{label}</button>)}</div><ErrorMessage error={action.error}/><div className="native-grid"><Card title="Chain height"><strong>{n.snapshot.data?.latestBlock||'—'}</strong><p>Synergy Testnet v3 · Chain 1266</p></Card><Card title="Indexed transactions"><strong>{n.snapshot.data?.totalTransactions||'—'}</strong><p>Atlas network index</p></Card><Card title="Validator nodes"><strong>{n.snapshot.data?.activeValidators??'—'}</strong><p>Active of {n.snapshot.data?.totalValidators??'—'} total</p></Card></div><div className="native-split"><Card title={lookup?'Search results':tab==='txs'?'Transactions':tab.split('/').at(-1)}><Resource value={value}>{data=><><Table rows={rows} onSelect={select} columns={lookup?[{key:'title',label:'Result'},{key:'type',label:'Type'},{key:'id',label:'Identifier',render:r=>short(r.id)}]:tab==='blocks'?[{key:'number',label:'Height'},{key:'txCount',label:'Transactions'},{key:'timestamp',label:'Indexed at'},{key:'validatorAddress',label:'Producer',render:r=>short(r.validatorAddress)}]:tab==='txs'?[{key:'hash',label:'Hash',render:r=>short(r.hash)},{key:'block_number',label:'Block'},{key:'status',label:'Status'},{key:'amount_nwei',label:'SNRG',render:r=>snrg(r.amount_nwei)}]:[{key:tab==='tokens'?'symbol':'address',label:tab==='tokens'?'Token':'Address',render:r=>short(r.symbol||r.address)},{key:'name',label:'Name'},{key:'status',label:'Status'}]}/>{!lookup&&<div className="native-actions"><button disabled={page<=1} onClick={()=>{clearSelection();setPage(p=>p-1)}}>Previous</button><span>Page {page} · {data.total??rows.length} indexed records</span><button disabled={rows.length<20} onClick={()=>{clearSelection();setPage(p=>p+1)}}>Next</button></div>}</>}</Resource></Card><Card title="Details">{detail?<><Detail data={detail.data}/><button onClick={()=>action.run(()=>{if(!n.permit('atlas','externalLinks'))throw new Error('External links are revoked.');return openExternal(`https://atlas.synergy-network.io/${detail.type==='transaction'?'tx':detail.type}/${encodeURIComponent(detail.key)}`);})}>View on Atlas</button></>:<p>Select a live record to inspect it.</p>}</Card></div></div>;
}
