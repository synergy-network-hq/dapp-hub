import {useEffect, useRef, useState} from 'react';
import {validatorUpdateObservation} from './target-health.js';
import {WorkspaceCard, WorkspaceButton} from './WorkspaceUI.jsx';

function remainingTime(seconds) {
 if (seconds === null) return 'Time remaining could not be verified';
 if (seconds === 0) return 'Update deadline reached';
 if (seconds < 60) return 'Less than a minute left';
 const hours = Math.floor(seconds / 3600), minutes = Math.floor(seconds % 3600 / 60);
 return [hours && hours+'h', minutes && minutes+'m'].filter(Boolean).join(' ')+' left at last check';
}

export function ValidatorUpdateNotice({notice, stale, onUpdates, onRetry}) {
 const retry = stale && onRetry ? <WorkspaceButton onClick={onRetry}>Check again</WorkspaceButton> : null;
 if (!notice) return retry ? <WorkspaceCard role="status" title="Update status unavailable" aside={retry}>
  <p>Couldn’t check for updates on the selected computer. Check its connection and try again.</p>
 </WorkspaceCard> : null;
 const {validator, components, stopped} = notice;
 const expired = components.some(row => row.expired);
 const heading = stale ? 'Last reported update required' : stopped ? 'Validator stopped · Update required' : 'Validator update required';
 return <WorkspaceCard role="alert" title={heading} className="nn-validator-update"
  aside={onUpdates ? <WorkspaceButton onClick={onUpdates}>Review updates</WorkspaceButton> : retry}>
  <p><bdi>{validator}</bdi></p>
  {stale ? <p>Couldn’t refresh this validator’s status. Check the selected computer again.</p>
   : expired ? <p>{stopped ? 'Install the required updates to resume validation.'
    : 'The 24-hour deadline has passed. '+(stopped === false ? 'The last check still showed the process running.' : 'The stop has not been confirmed.')}</p>
    : <p>Install these updates within 24 hours of discovery to keep your validator running.</p>}
  <ul>{components.map(row => <li key={row.component}><strong>{row.component}</strong> · Installed {row.installed} · Latest {row.latest}
   {!stale && <> · {remainingTime(row.seconds)}</>}</li>)}</ul>
 </WorkspaceCard>;
}

// Key this component to the selected target, network incarnation and permission
// session. Never retain operator observations in browser storage or public logs.
export function ValidatorUpdateAlert({read, current, profile, refresh, autoRefresh, refreshSeconds, reviewing, onUpdates}) {
 const [notice, setNotice] = useState(null);
 const [stale, setStale] = useState(false);
 const checkNow = useRef(null);
 const scope = useRef();
 scope.current = {read, current, profile};
 useEffect(() => {
  let active = true, pending = false;
  function clear() { setNotice(null); setStale(false); }
  async function check() {
   if (!active || pending || document.hidden) return;
   if (!scope.current.current()) { clear(); return; }
   pending = true;
   try {
    const value = await scope.current.read();
    if (!active) return;
    if (!scope.current.current()) { clear(); return; }
    setNotice(validatorUpdateObservation(value, scope.current.profile));
    setStale(false);
   } catch {
    if (active) {
     if (!scope.current.current()) clear();
     else setStale(true);
    }
   } finally { pending = false; }
  }
  checkNow.current = check;
  const timer = autoRefresh ? setInterval(check, Math.max(10, Number(refreshSeconds) || 30) * 1000) : null;
  document.addEventListener('visibilitychange', check);
  return () => {
   active = false;
   checkNow.current = null;
   if (timer !== null) clearInterval(timer);
   document.removeEventListener('visibilitychange', check);
  };
 }, [autoRefresh, refreshSeconds]);
 // Opening Updates is an explicit read even if periodic refresh is disabled.
 // Coalesce repeated clicks with the same in-flight native health observation.
 useEffect(() => { void checkNow.current?.(); }, [refresh, autoRefresh, refreshSeconds]);
 useEffect(() => { if (reviewing) void checkNow.current?.(); }, [reviewing]);
 return <ValidatorUpdateNotice notice={notice} stale={stale} onUpdates={onUpdates}
  onRetry={reviewing ? () => checkNow.current?.() : null}/>;
}
