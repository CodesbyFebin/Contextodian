# Contextodian MCP (stdio, protocol v2 SDK)

MCP server providing five tools: list vault source IDs, engineer unverified context, admit signed intent, execute admitted intent, independently recheck receipts.

Install and verify:

    cd mcp-server
    npm install
    npm run smoke
    npm start

Set CONTEXTODIAN_API_URL (default: http://127.0.0.1:4000) and CONTEXTODIAN_API_KEY in your MCP host environment. Keep the key out of source and shell history.

This MCP adapter communicates with an already running Contextodian API. It does NOT sign intents or provide bypass access. Use the browser Proof Gate or a trusted agent signer to generate Ed25519 signatures. Its unverified engineering tool is explicitly named accordingly.

The server uses the official 2026 MCP TypeScript SDK v2 server and client packages via JavaScript ESM. Only local or Docker-internal upstream API hosts are accepted. This adapter is not an externally exposed HTTP MCP service.
