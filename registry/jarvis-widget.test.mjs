import test from 'node:test';
import assert from 'node:assert/strict';
import {fileURLToPath} from 'node:url';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {createServer} from 'vite';
import react from '@vitejs/plugin-react';

// The application build compiles index.jsx separately from the dashboard entry.
test('all four dashboard entries render Jarvis with revoked app access', async () => {
  const sdk = '@synergy-network/portal-native/dapp-sdk';
  const server = await createServer({
    root: fileURLToPath(new URL('../', import.meta.url)),
    configFile: false,
    server: {middlewareMode: true, hmr: false, watch: null},
    optimizeDeps: {noDiscovery: true},
    plugins: [react(), {
      name: 'offline-portal-fixture',
      enforce: 'pre',
      resolveId(id) { if (id === sdk) return '\0fixture'; },
      load(id) {
        if (id !== '\0fixture') return;
        return `
          export const useNative = () => ({
            permit: () => false, endpoint: {chainId: 1266}, endpointId: 'test',
            snapshot: {data: {latestBlock: 'private-example'}},
            account: {data: {walletBalanceNwei: 'private-example'}},
            governance: {data: {complete: false, coverage: 'private-example'}},
            wallet: {connection: {address: 'private-example'}}
          });
          export const useResource = () => ({});
          export const atlas = () => { throw Error('unexpected request'); };
          export const rpc = atlas;
          export const snrg = String, short = String, ErrorMessage = () => null;
        `;
      },
    }],
  });
  try {
    for (const [app, widgetKey] of Object.entries({
      atlas: 'latest-block', nodenetwork: 'network', wallet: 'balance', keystone: 'proposals',
    })) {
      const {DappWidget} = await server.ssrLoadModule('/' + app + '/src/Widget.jsx');
      const html = renderToStaticMarkup(createElement(DappWidget, {widgetKey}));
      assert.match(html, /Ask Jarvis/);
      assert.doesNotMatch(html, /private-example/);
    }
  } finally {
    await server.close();
  }
});
