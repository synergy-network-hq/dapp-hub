import {useState} from 'react';
import {Card, Detail, ErrorMessage, useAction, useNative} from '@synergy-network/portal-native/dapp-sdk';
import {amount} from '@synergy-network/dapp-data-view';
import {WalletContacts} from './WalletContacts.jsx';
import {WalletRelayStatus} from './WalletRelayStatus.jsx';
import {Receive} from './WalletReceive.jsx';
import {isProtectedWalletAddress} from './wallet-address.js';
import {observedSnrgNwei} from './snrg-balance.js';
import './wallet.css';

// Owned by Wallet and mounted directly by Portal. The paired session supplies
// the public account. Only the native adapter can establish or revoke it.
function AccountSummary({observation, address}) {
  const data = observation.data;
  const value = data?.identity === address && typeof data.balance_nwei === 'string'
    ? observedSnrgNwei(data.balance_nwei) : null;
  if (observation.loading) return <p role="status">Checking balance…</p>;
  if (observation.error) return <p role="status">Balance unavailable. Try refreshing.</p>;
  if (value === null) return <p role="status">{data == null ? 'No account record returned.' : 'This balance could not be matched to your account.'}</p>;
  return <>
    <h2>{amount(value)} <span>tSNRG</span></h2>
    <p>Reported by Core{data.stored_anchor?.height && ' at block ' + data.stored_anchor.height}</p>
  </>;
}

function WalletShortcuts({onOpen}) {
  return <nav aria-label="Wallet tools" className="wallet-shortcuts">
    {[
      ['approvals', 'Approvals', 'Review requests and decisions'],
      ['security', 'Connected dApps', 'Manage each app’s access'],
      ['wallet-connection', 'Connection settings', 'Manage pairing and recovery'],
    ].map(([id, name, text]) => <button type="button" key={id} onClick={() => onOpen(id)}>
      <span><strong>{name}</strong><small>{text}</small></span>
      <svg viewBox="0 0 24 24" width="18" height="18" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="1.8"><path d="m9 6 6 6-6 6"/></svg>
    </button>)}
  </nav>;
}

export default function PortalWallet({onOpen}) {
  const n = useNative();
  const {wallet, endpoint, account} = n;
  const connection = wallet.connection;
  const [section, setSection] = useState('Overview');
  const [copied, setCopied] = useState(false);
  const copy = useAction();
  const network = endpoint.name + ' · Chain ' + endpoint.chainId;
  const canUse = () => Boolean(!n.recoverySuspended && n.walletConsentSession &&
    connection?.chainId === 'synergy:9969' && endpoint.chainId === 9969 &&
    wallet.isCurrentConnection(wallet.connectionRevision, connection.address, connection.chainId));
  const connected = canUse();
  const contactKey = ['synergy-wallet-contacts', endpoint.networkKey, endpoint.chainId, endpoint.genesisHash, 'v1'].join(':');
  const receive = connected && isProtectedWalletAddress(connection.address);
  const sections = ['Overview', ...(receive ? ['Receive'] : []), 'Address book', 'Connections'];
  const current = connected && sections.includes(section) ? section : 'Overview';

  return <div className="wallet-migrated portal-wallet">
    <section aria-label="Synergy Wallet" className="wallet-feature">
      <div className="wallet-feature-content">
        <div className="wallet-network-label">{network}</div>
        {connected ? <>
          <AccountSummary observation={account} address={connection.address}/>
          <div className="wallet-address-line">{connection.address}</div>
          <div className="native-actions">
            <button type="button" disabled={copy.busy} onClick={() => copy.run(async () => {
              if (!canUse()) return;
              await navigator.clipboard.writeText(connection.address);
              if (canUse()) setCopied(true);
            })}>{copied ? 'Address copied' : 'Copy address'}</button>
            {receive && <button type="button" onClick={() => setSection('Receive')}>Show QR code</button>}
            <button type="button" onClick={account.reload} disabled={account.loading}>Refresh balance</button>
          </div>
          <ErrorMessage error={copy.error}/>
        </> : connection ? <>
          <h2>Check your connection</h2>
          <p>The connected account doesn’t match this network or session.</p>
          <button type="button" onClick={() => onOpen('wallet-connection')}>Manage connection</button>
        </> : <>
          <h2>Connect Synergy Wallet</h2>
          <p>View your balance and receive tSNRG in Portal. Your signing keys stay on your device.</p>
          <button type="button" className="wallet-connect" disabled={!!wallet.pending || n.recoverySuspended}
            onClick={wallet.openConnection}>{wallet.pending ? 'Connecting…' : 'Connect wallet'}</button>
        </>}
      </div>
      <img src="/assets/wallet.png" alt="" className="wallet-feature-art"/>
    </section>
    {connected && <div className="native-tabs" role="group" aria-label="Wallet views">
      {sections.map(name => <button type="button" key={name} aria-pressed={current === name}
        onClick={() => setSection(name)}>{name}</button>)}
    </div>}
    {current === 'Overview' && <>
      {connected && <Card title="Connected wallet">
        <Detail data={{wallet: connection.walletName, network, signing: 'Approve on your connected device'}}/>
        <p>Use your connected wallet to send funds. Portal can read this account and display its receive address.</p>
      </Card>}
      <WalletShortcuts onOpen={onOpen}/>
    </>}
    {current === 'Receive' && <Receive account={connection.address} endpoint={endpoint}
      endpointKey={contactKey} consentSession={n.walletConsentSession} canUse={canUse}/>}
    {current === 'Address book' && <WalletContacts storageKey={contactKey} network={network} canWrite={canUse}/>}
    {current === 'Connections' && <>
      <Card title="Phone session">
        <Detail data={{wallet: connection.walletName, network,
          connectedAt: n.session?.connectedAt ? new Date(n.session.connectedAt).toLocaleString() : undefined}}/>
        <WalletRelayStatus connection={connection}/>
      </Card>
      <WalletShortcuts onOpen={onOpen}/>
    </>}
  </div>;
}
