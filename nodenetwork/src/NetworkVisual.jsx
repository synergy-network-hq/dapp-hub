import {useId, useEffect, useRef} from 'react';

// Decorative orbital illustration. The satellites do not represent validator counts.
export function NetworkVisual(){
 const id=useId().replaceAll(':',''), ref=useRef(null);
 useEffect(()=>{
  const layer=ref.current, parent=layer.parentElement;
  const motion=window.matchMedia('(prefers-reduced-motion: reduce)');
  let frame;
  const reset=()=>{
   cancelAnimationFrame(frame);
   layer.style.removeProperty('--drift-x');
   layer.style.removeProperty('--drift-y');
  };
  function move(event){
   if(motion.matches || event.pointerType==='touch')return;
   const bounds=parent.getBoundingClientRect();
   cancelAnimationFrame(frame);
   frame=requestAnimationFrame(()=>{
    layer.style.setProperty('--drift-x',((event.clientX-bounds.left)/bounds.width-.5)*22+'px');
    layer.style.setProperty('--drift-y',((event.clientY-bounds.top)/bounds.height-.5)*14+'px');
   });
  }
  parent.addEventListener('pointermove',move);
  parent.addEventListener('pointerleave',reset);
  motion.addEventListener('change',reset);
  return ()=>{reset();parent.removeEventListener('pointermove',move);parent.removeEventListener('pointerleave',reset);motion.removeEventListener('change',reset);};
 },[]);
 const url=name=>'url(#'+id+name+')';
 return <svg className="nn-art" ref={ref} viewBox="0 0 460 254" fill="none" aria-hidden="true">
  <defs>
   <linearGradient id={id+'edge'} x2=".85" y2="1"><stop stopColor="#cafbee"/><stop offset=".31" stopColor="#4cf5c3"/><stop offset=".94" stopColor="#2da1ff"/></linearGradient>
   <linearGradient id={id+'glass'} x1=".26" y1="0" x2=".74" y2="1"><stop stopColor="#29e7be" stopOpacity=".45"/><stop offset="1" stopColor="#0864e4" stopOpacity=".15"/></linearGradient>
   <linearGradient id={id+'left'} x2="1" y2=".5"><stop stopColor="#35d4bd"/><stop offset=".24" stopColor="#176977"/><stop offset="1" stopColor="#10244f"/></linearGradient>
   <radialGradient id={id+'light'}><stop stopColor="#55fbc0" stopOpacity=".64"/><stop offset="1" stopColor="#28dfbe" stopOpacity="0"/></radialGradient>
   <pattern id={id+'dots'} width="14" height="14" patternUnits="userSpaceOnUse"><circle cx="2" cy="2" r=".85" fill="#64deff" opacity=".28"/></pattern>
  </defs>
  <g className="nn-sky"><rect width="460" height="254" fill={url('dots')}/>
   {[93,123,155,193].map((r,i)=><ellipse key={r} cx="238" cy="131" rx={r} ry={r*.52} stroke={url('edge')} opacity={.44-i*.073} strokeDasharray={i%2?'3 6':undefined}/>)}
   <path d="M0 82L102 140L235 65L366 140L460 86M-2 201L143 119L309 212L465 123M35 20L230 130L429 17M245 131L445 245" stroke={url('edge')} strokeOpacity=".32"/>
   {[[102,140],[366,140],[309,212],[122,69],[389,40],[65,184],[402,221],[176,197],[314,82]].map(([x,y],i)=>
    <g key={x} transform={'translate('+x+' '+y+')'}><circle r="15" fill={url('light')} className="nn-signal" style={{animationDelay:-i*.5+'s'}}/><circle r="3" fill="#8afce0"/><circle r="6" stroke="#4cc7cd" opacity=".5"/></g>)}
  </g>
  <g className="nn-core"><g className="nn-float">
   {[42,21,0].map((y,i)=><g key={y} transform={'translate(0 '+y+')'}>
    <path d="M166 122V108L238 72L310 108V122L238 161Z" fill="#061929" stroke={url('edge')}/>
    <path d="M166 108L238 146V161L166 122Z" fill={url('left')} stroke="#86fadb"/>
    <path d="M166 108L238 68L310 108L238 146Z" fill="#092736" stroke={url('edge')} strokeWidth="1.5"/>
    <path d="M166 108L238 68L310 108L238 146Z" fill={url('glass')}/>
    <path d="M246 150L291 126" stroke={url('edge')} strokeWidth="2"/>
    <circle cx="300" cy="121.5" r="2" fill="#7effb5"/>
   </g>)}
   <ellipse cx="238" cy="104" rx="74" ry="43" fill={url('light')}/>
   <path d="M200 58L238 37L276 58V101L238 122L200 101Z" fill={url('glass')} stroke={url('edge')} strokeWidth="1.6"/>
   <path d="M200 58L238 79L276 58M238 79V122" stroke="#97ffe8" strokeWidth="1.6"/>
   <path d="M200 58L238 37L276 58L238 79Z" fill="#aeffed" opacity=".37"/>
   <path d="M218 58L238 47L258 58L238 69Z" fill="#b7ffed" stroke="white"/>
   <path d="M210 76V95L226 104M268 76V95L251 104" stroke="#98ffeb" strokeWidth="1.3"/>
  </g></g>
 </svg>;
}
