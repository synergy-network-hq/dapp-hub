# Jarvis in bundled Portal applications

Atlas, Keystone, NodeNetwork and Wallet expose **Ask Jarvis** in each application and dashboard widget. Choose **Explain this view** or ask a question. The app prepares a short summary from fields it already has permission to display. Refresh the app and ask again for an updated reading. Closing the panel clears the last 20 exchanges held in memory.

- In Atlas, select a transaction or block and ask “Explain this transaction” or “Explain this block”. Native amounts use exact nwei. Check execution and receipt events before drawing conclusions about transfers.
- In NodeNetwork, ask “What is the network status?” for the selected public endpoint’s observation time, readiness and available feeds. Missing feeds are identified individually. The dashboard uses the Portal snapshot. For installation guidance, describe the failed step without credentials.
- In Keystone, select a proposal and ask about its voting window. The answer uses the current indexed record and flags partial coverage.
- In Wallet, ask “Which network is connected?” or explain the current tab. Only connection compatibility and tab guidance enter the answer.

The assistant works locally. It receives formatted text, has no controller or signing interface and makes no additional network requests.

Maintain the interface and topic routing here. Refresh guidance, installation support and jokes from the shared Jarvis checkout using `node scripts/export-hub-help.mjs /path/to/dapp-hub/jarvis/offline`. Run registry validation, tests and all four builds per CONTRIBUTING.md. Keep the native SDK, permissions and qualification gates intact.

Local verification on macOS used the four questions above in an isolated React component in one Chrome tab. Each returned its corresponding guidance and cleared on reopen. The registry self-test, validation, four tests and four unsigned builds passed. Installed Portal and signed artifacts remain unverified.

The expanded macOS checks passed eight tests, including a local Portal SDK fixture rendering all four widget entries with permissions revoked. Fixtures verified exact transaction amounts, zero counts, missing feeds, chain mismatch, proposal refresh and Wallet network mismatch. Registry self-tests, all 17 manifests and all four unsigned application builds passed. The separate Portal migration PR overlaps the application sources and needs reconciliation before adopting that branch.
