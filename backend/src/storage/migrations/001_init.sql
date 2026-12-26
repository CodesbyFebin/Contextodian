-- Contextodian RC1 schema. Every row is owned by exactly one tenant; every query
-- in pg-store.js filters by the authenticated tenant_id.

CREATE TABLE IF NOT EXISTS contextodian_records (
  tenant_id   text        NOT NULL,
  collection  text        NOT NULL,
  id          text        NOT NULL,
  doc         jsonb       NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, collection, id)
);

CREATE INDEX IF NOT EXISTS contextodian_records_collection
  ON contextodian_records (tenant_id, collection, created_at);

-- Signed trust intents. The unique index is the durable replay guard: a second
-- admission with the same (tenant, agent, nonce) fails the transaction.
CREATE TABLE IF NOT EXISTS contextodian_intents (
  tenant_id   text        NOT NULL,
  id          text        NOT NULL,
  agent_id    text        NOT NULL,
  state       text        NOT NULL,
  nonce       text        NOT NULL,
  admitted_at timestamptz NOT NULL,
  updated_at  timestamptz NOT NULL DEFAULT now(),
  doc         jsonb       NOT NULL,
  PRIMARY KEY (tenant_id, id)
);

CREATE UNIQUE INDEX IF NOT EXISTS contextodian_intents_nonce
  ON contextodian_intents (tenant_id, agent_id, nonce);

CREATE INDEX IF NOT EXISTS contextodian_intents_state
  ON contextodian_intents (tenant_id, state);

-- Scoped API keys. Only the SHA-256 hash of a key is stored.
CREATE TABLE IF NOT EXISTS contextodian_api_keys (
  key_hash   text        PRIMARY KEY,
  id         text        NOT NULL,
  tenant_id  text        NOT NULL,
  subject    text        NOT NULL,
  scopes     text[]      NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz
);

CREATE INDEX IF NOT EXISTS contextodian_api_keys_tenant
  ON contextodian_api_keys (tenant_id);
