-- RC5 AuditVault: the audit chain moves out of the generic records table into tables
-- with a per-tenant sequence primary key and a per-tenant head row that serializes
-- appends (SELECT ... FOR UPDATE). Two concurrent transactions cannot take the same seq.
--
-- Existing RC4 audit events (stored as records with collection = 'audit_events') are
-- copied across unchanged; their v1 hashes still verify.

CREATE TABLE IF NOT EXISTS contextodian_audit_events (
  tenant_id text   NOT NULL,
  seq       bigint NOT NULL,
  id        text   NOT NULL,
  at        timestamptz NOT NULL,
  actor     text   NOT NULL,
  action    text   NOT NULL,
  subject   text,
  prev_hash text   NOT NULL,
  hash      text   NOT NULL,
  doc       jsonb  NOT NULL,
  PRIMARY KEY (tenant_id, seq)
);

CREATE TABLE IF NOT EXISTS contextodian_audit_heads (
  tenant_id  text   PRIMARY KEY,
  seq        bigint NOT NULL,
  hash       text   NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS contextodian_audit_checkpoints (
  id         text   PRIMARY KEY,
  tenant_id  text   NOT NULL,
  seq        bigint NOT NULL,
  hash       text   NOT NULL,
  key_id     text   NOT NULL,
  created_at timestamptz NOT NULL,
  doc        jsonb  NOT NULL
);

CREATE INDEX IF NOT EXISTS contextodian_audit_checkpoints_tenant
  ON contextodian_audit_checkpoints (tenant_id, seq);

ALTER TABLE contextodian_audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE contextodian_audit_events FORCE ROW LEVEL SECURITY;
CREATE POLICY contextodian_audit_events_tenant ON contextodian_audit_events
  USING (tenant_id = current_setting('contextodian.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('contextodian.tenant_id', true));

ALTER TABLE contextodian_audit_heads ENABLE ROW LEVEL SECURITY;
ALTER TABLE contextodian_audit_heads FORCE ROW LEVEL SECURITY;
CREATE POLICY contextodian_audit_heads_tenant ON contextodian_audit_heads
  USING (tenant_id = current_setting('contextodian.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('contextodian.tenant_id', true));

ALTER TABLE contextodian_audit_checkpoints ENABLE ROW LEVEL SECURITY;
ALTER TABLE contextodian_audit_checkpoints FORCE ROW LEVEL SECURITY;
CREATE POLICY contextodian_audit_checkpoints_tenant ON contextodian_audit_checkpoints
  USING (tenant_id = current_setting('contextodian.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('contextodian.tenant_id', true));

-- Copy RC4 audit events and seed the head row per tenant.
INSERT INTO contextodian_audit_events (tenant_id, seq, id, at, actor, action, subject, prev_hash, hash, doc)
SELECT tenant_id, (doc->>'seq')::bigint, doc->>'id', (doc->>'at')::timestamptz, doc->>'actor',
       doc->>'action', doc->>'subject', doc->>'prev_hash', doc->>'hash', doc
  FROM contextodian_records
 WHERE collection = 'audit_events'
ON CONFLICT (tenant_id, seq) DO NOTHING;

DELETE FROM contextodian_records WHERE collection = 'audit_events';

INSERT INTO contextodian_audit_heads (tenant_id, seq, hash)
SELECT tenant_id, max(seq), (array_agg(hash ORDER BY seq DESC))[1]
  FROM contextodian_audit_events
 GROUP BY tenant_id
ON CONFLICT (tenant_id) DO UPDATE
  SET seq = GREATEST(contextodian_audit_heads.seq, EXCLUDED.seq),
      hash = CASE WHEN EXCLUDED.seq >= contextodian_audit_heads.seq THEN EXCLUDED.hash
                  ELSE contextodian_audit_heads.hash END,
      updated_at = now();
