# Jarvis in bundled Portal applications

Atlas, Keystone, NodeNetwork and Wallet expose **Ask Jarvis** above their app content. This offline subset runs within the app's existing permissions. It accepts typed questions only, keeps the last 20 exchanges in component memory and clears them on close or unmount. No account, controller, endpoint, model or network connection is supplied. It cannot verify live status.

Try “Explain a transaction receipt”, “Does my vote meet quorum?”, “NodeNetwork installation failed” and “Why is my balance missing?” in the respective apps. Follow up with a non-sensitive installation error or ask for a joke. Close and reopen to verify that the transcript clears.

Maintain the interface and topic routing here. Refresh guidance, installation support and jokes from the shared Jarvis checkout using `node scripts/export-hub-help.mjs /path/to/dapp-hub/jarvis/offline`. Run registry validation, tests and all four builds per CONTRIBUTING.md. Keep the native SDK, permissions and qualification gates intact.

Local verification on macOS used the four questions above in an isolated React component in one Chrome tab. Each returned its corresponding guidance and cleared on reopen. The registry self-test, validation, four tests and four unsigned builds passed. Installed Portal and signed artifacts remain unverified.
