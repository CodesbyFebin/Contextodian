# Contextodian — Context Engineering Infrastructure for AI

**Evidence-first context packs for agents, with transparent token estimates and source references.**

Contextodian is a self-hostable, single-workspace full-stack MVP. It takes a task and a set of source documents, selects relevant excerpts, deduplicates them, applies limited PII masking, and constructs a source-linked pack with a token budget and SHA-256 digest.

## Features
- React/Vite web dashboard: Engineer, Vault, Agents, Factory, Marketplace, History, Usage
- Express API authenticated via one workspace API key (no public user accounts in this MVP)
- Token budget enforcement using the documented **UTF-8 bytes / 4 estimate**
- Task relevance ranking, duplicate elimination, and limited email/token-pattern masking
- JSON-on-disk persistence with atomic file replacement
- Agent registration (registry only; no real model connections)
- Batch factory runs (up to 50 tasks), context history, and private marketplace entries
- Docker Compose and Node.js tests

**100:10 is an optimization target, not a guaranteed compression ratio, accuracy score, or certification.** Models and billing are not connected. Local AI is a roadmap feature, not a simulated chat.

## Quick start
Requires Node.js 22+.
```bash
cp .env.example .env
# Set CONTEXTODIAN_API_KEY to a randomly generated secret (24+ characters)
cd backend && npm install && npm test && npm start
# Another terminal:
cd frontend && npm install && npm run dev
```
Visit http://localhost:5173 and enter the configured workspace API key in the dashboard.

## Docker
```bash
cp .env.example .env
# Edit CONTEXTODIAN_API_KEY
docker compose up --build
```
API: http://localhost:4000/health, dashboard: http://localhost:5173.

## API
All `/v1/*` endpoints require `Authorization: Bearer <CONTEXTODIAN_API_KEY>`. Health endpoint does not.
- `POST /v1/context` — task, optional sources, max_tokens
- `POST /v1/context/optimize` — deterministic re-engineering, not artificial certification
- `GET /v1/sources`, `POST /v1/sources`, `DELETE /v1/sources/:id`
- `GET /v1/agents`, `POST /v1/agents`, `DELETE /v1/agents/:id`
- `GET /v1/runs`
- `POST /v1/factory/run` — tasks array, max_tokens
- `GET /v1/marketplace`, `POST /v1/marketplace`, `DELETE /v1/marketplace/:id`
- `GET /v1/billing/usage` — estimated usage; **billing not configured**

Example:
```bash
curl -X POST localhost:4000/v1/context \
  -H "Authorization: Bearer $CONTEXTODIAN_API_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"task":"Fix login","sources":[{"id":"auth","text":"Fix login by checking token expiry and session cookies."}],"max_tokens":200}'
```

## Security and limitations
This is a local MVP, not independently security-audited enterprise infrastructure. Never expose a shared workspace API key in public deployments; use a proper user/OAuth auth gateway and per-user authorization first. The browser stores the key only in React component state, not localStorage. Key is transmitted to the same-origin Vite proxy. Rate limiting is process-local; persistent JSON storage is unsuitable for multiple API writers. The masking rules are not comprehensive DLP. API is bound to loopback on the Docker host, by default. No claims of guaranteed 100/100 or compliance certification.

## Roadmap
PostgreSQL/pgvector, hybrid retrieval, MCP connectors, local model inference (Ollama, LM Studio, WebLLM), multi-workspace roles, audit-grade tracing, tested task-success evaluation, real billing.


## v2 Trust Gate (experimental)

The Proof Gate dashboard signs a short-lived Ed25519 intent in-browser, registers a public JWK, requests source admission, executes once, and verifies SHA-256 context and source hashes. Use the Vault tab to create a source first. The private key is ephemeral and not stored.

- POST /v2/agents — register agent signing public key
- POST /v2/intents — admit a signed context request
- POST /v2/context — execute admitted intent once
- GET /v2/receipts/:id/verify — recheck provenance and deterministic replay
- POST /v2/models/ollama/chat — optional real Ollama integration, disabled by default

See docs/TRUST_PROTOCOL.md and AGENTS.md. CI must pass before merger. Receipts are **not server-signed**; VERIFIED does **not** prove factual correctness.

## Local CLI

Run without installing any additional CLI dependencies:

    node cli/contextodian.mjs --task "Explain retries" --source README.md --max-tokens 500

