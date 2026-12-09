BEGIN;
CREATE TABLE IF NOT EXISTS enterprise_workspaces (id text PRIMARY KEY, name text NOT NULL);
CREATE TABLE IF NOT EXISTS enterprise_members (workspace_id text REFERENCES enterprise_workspaces(id), subject text NOT NULL, role text NOT NULL CHECK(role IN ('owner','admin','editor','viewer')), PRIMARY KEY(workspace_id,subject));
CREATE TABLE IF NOT EXISTS enterprise_documents (workspace_id text REFERENCES enterprise_workspaces(id), id uuid NOT NULL, name text NOT NULL, PRIMARY KEY(workspace_id,id));
CREATE TABLE IF NOT EXISTS enterprise_document_versions (workspace_id text NOT NULL, document_id uuid NOT NULL, version integer NOT NULL CHECK(version>0), body text NOT NULL, content_hash text NOT NULL CHECK(length(content_hash)=64), created_by text NOT NULL, created_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY(workspace_id,document_id,version), FOREIGN KEY(workspace_id,document_id) REFERENCES enterprise_documents(workspace_id,id));
CREATE TABLE IF NOT EXISTS enterprise_nonces (workspace_id text REFERENCES enterprise_workspaces(id), nonce text NOT NULL, expires_at timestamptz NOT NULL, PRIMARY KEY(workspace_id,nonce));
COMMIT;
