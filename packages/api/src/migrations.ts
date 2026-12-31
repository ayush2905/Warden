import type { Pool } from "pg";

/**
 * Schema migrations, applied in order and recorded in `schema_migrations`.
 * Never edit a migration that has shipped: add a new one.
 *
 * Times are Unix epoch milliseconds (bigint) from the application clock, so tests can
 * move time. Amounts are numeric(78, 0): the full uint256 range in base units.
 */
export const MIGRATIONS: readonly { readonly id: string; readonly sql: string }[] = [
  {
    id: "001_init",
    sql: `
create table tenants (
  id          text primary key,
  name        text not null,
  created_ms  bigint not null
);

-- API keys identify the tenant only (D32). We store a SHA-256 of the key, never the key.
create table api_keys (
  key_hash    text primary key check (key_hash ~ '^[0-9a-f]{64}$'),
  tenant_id   text not null references tenants(id),
  label       text not null,
  created_ms  bigint not null,
  revoked_ms  bigint
);

create table agents (
  tenant_id      text not null references tenants(id),
  agent_id       text not null,
  chain_id       integer not null,
  safe           text not null check (safe ~ '^0x[0-9a-f]{40}$'),
  agent_address  text not null check (agent_address ~ '^0x[0-9a-f]{40}$'),
  created_ms     bigint not null,
  primary key (tenant_id, agent_id),
  unique (chain_id, safe)
);

-- Versioned policies (D9). The active policy is the highest version.
create table policies (
  tenant_id   text not null,
  agent_id    text not null,
  version     integer not null check (version > 0),
  body        text not null,
  created_by  text not null,
  created_ms  bigint not null,
  primary key (tenant_id, agent_id, version),
  foreign key (tenant_id, agent_id) references agents(tenant_id, agent_id)
);

-- One row per signed intent. The primary key makes intent ids single-use (D46).
create table intents (
  tenant_id          text not null,
  intent_id          text not null,
  agent_id           text not null,
  intent_hash        text not null,
  signed_intent      text not null,
  decision_fields    text not null,
  token              text not null,
  to_address         text not null,
  amount             numeric(78, 0) not null check (amount >= 0),
  submitted_ms       bigint not null,
  status             text not null check (status in
                       ('held', 'rejected', 'awaiting_signature', 'broadcasting', 'executed', 'superseded', 'cancelled')),
  last_decision      text not null,
  approver_id        text,
  approved_ms        bigint,
  safe_tx            text,
  safe_tx_hash       text,
  sign_by_ms         bigint,
  agent_signature    text,
  signatures         text,
  cosigned_ms        bigint,
  cosigned_block     numeric(78, 0),
  eth_tx_hash        text,
  last_error         text,
  executed_tx_hash   text,
  executed_block     numeric(78, 0),
  executed_ms        bigint,
  updated_ms         bigint not null,
  primary key (tenant_id, intent_id),
  foreign key (tenant_id, agent_id) references agents(tenant_id, agent_id)
);
create index intents_rolling on intents (tenant_id, agent_id, token, status);

-- The approve records the signer checks (D12). One row per Safe transaction hash.
-- A row can be replaced only when it lapsed unused (D48, docs/adr/0005).
create table approvals (
  chain_id              integer not null,
  safe                  text not null,
  safe_tx_hash          text not null,
  tenant_id             text not null,
  intent_id             text not null,
  token                 text not null,
  to_address            text not null,
  amount                numeric(78, 0) not null,
  agent_signer          text not null,
  decision_fingerprint  text not null check (decision_fingerprint ~ '^[0-9a-f]{64}$'),
  sign_by_ms            bigint not null,
  consumed_ms           bigint,
  created_ms            bigint not null,
  primary key (chain_id, safe, safe_tx_hash)
);

-- Append-only, hash-chained evidence log (D10), one chain per tenant.
create table audit_log (
  tenant_id   text not null references tenants(id),
  seq         bigint not null check (seq > 0),
  kind        text not null,
  intent_id   text,
  created_ms  bigint not null,
  body        text not null,
  prev_hash   text not null check (prev_hash ~ '^[0-9a-f]{64}$'),
  hash        text not null check (hash ~ '^[0-9a-f]{64}$'),
  primary key (tenant_id, seq)
);
create index audit_log_intent on audit_log (tenant_id, intent_id);

create function audit_log_append_only() returns trigger language plpgsql as $$
begin
  raise exception 'audit_log is append-only';
end
$$;
create trigger audit_log_no_update_delete before update or delete on audit_log
  for each row execute function audit_log_append_only();
create trigger audit_log_no_truncate before truncate on audit_log
  for each statement execute function audit_log_append_only();
`,
  },
  {
    id: "002_console",
    sql: `
-- Where pending policy changes are announced when the tenant has a single member (D28).
alter table tenants add column security_contact text;

-- Humans who use the dashboard (D20). Roles are fixed: admin, approver, viewer.
create table members (
  tenant_id        text not null references tenants(id),
  member_id        text not null,
  -- WebAuthn user handle: random, never personal data. Identifies the member at passkey login.
  user_handle      text not null unique,
  email            text not null,
  name             text not null,
  roles            text[] not null check (cardinality(roles) > 0 and roles <@ array['admin', 'approver', 'viewer']),
  status           text not null check (status in ('invited', 'active', 'removed')),
  invited_by       text not null,
  created_ms       bigint not null,
  activated_ms     bigint,
  removed_ms       bigint,
  primary key (tenant_id, member_id)
);
create unique index members_live_email on members (tenant_id, lower(email)) where status <> 'removed';

-- Single-use invitation links. Only a SHA-256 of the token is stored.
create table invites (
  token_hash   text primary key check (token_hash ~ '^[0-9a-f]{64}$'),
  tenant_id    text not null,
  member_id    text not null,
  created_ms   bigint not null,
  expires_ms   bigint not null,
  used_ms      bigint,
  foreign key (tenant_id, member_id) references members(tenant_id, member_id)
);

create table passkeys (
  credential_id  text primary key,
  tenant_id      text not null,
  member_id      text not null,
  public_key     text not null,
  counter        bigint not null,
  transports     text[] not null,
  aaguid         text not null,
  created_ms     bigint not null,
  last_used_ms   bigint,
  revoked_ms     bigint,
  foreign key (tenant_id, member_id) references members(tenant_id, member_id)
);

-- Every WebAuthn challenge we issue: single use, short-lived. A step-up challenge is bound
-- to one action: the challenge is the SHA-256 of the canonical action and a random nonce.
create table webauthn_challenges (
  challenge    text primary key,
  purpose      text not null check (purpose in ('register', 'login', 'step_up')),
  tenant_id    text,
  member_id    text,
  action       text,
  nonce        text,
  created_ms   bigint not null,
  expires_ms   bigint not null,
  used_ms      bigint
);

-- Dashboard sessions. Only a SHA-256 of the cookie value is stored.
create table sessions (
  token_hash    text primary key check (token_hash ~ '^[0-9a-f]{64}$'),
  tenant_id     text not null,
  member_id     text not null,
  credential_id text not null,
  created_ms    bigint not null,
  last_seen_ms  bigint not null,
  expires_ms    bigint not null,
  revoked_ms    bigint,
  foreign key (tenant_id, member_id) references members(tenant_id, member_id)
);

-- Proposed policy changes (D21, D28). Tightening applies at once; loosening waits.
create table policy_changes (
  tenant_id      text not null,
  change_id      text not null,
  agent_id       text not null,
  base_version   integer,
  proposed       text not null,
  direction      text not null check (direction in ('tighten', 'loosen')),
  status         text not null check (status in ('pending', 'applied', 'cancelled')),
  proposed_by    text not null,
  proposed_ms    bigint not null,
  activates_ms   bigint,
  resolved_by    text,
  resolved_ms    bigint,
  resolution     text,
  applied_version integer,
  primary key (tenant_id, change_id),
  foreign key (tenant_id, agent_id) references agents(tenant_id, agent_id)
);
-- One pending change per policy (D28).
create unique index policy_changes_one_pending on policy_changes (tenant_id, agent_id) where status = 'pending';

-- Transactional outbox for email (D44). Written in the same transaction as the event.
-- 'summary' is safe to show in the dashboard; 'body' may hold an invitation link and is
-- cleared once delivery ends.
create table notifications (
  id               bigserial primary key,
  tenant_id        text not null references tenants(id),
  kind             text not null,
  recipient        text not null,
  subject          text not null,
  summary          text not null,
  body             text,
  status           text not null check (status in ('pending', 'sent', 'failed')),
  attempts         integer not null default 0,
  next_attempt_ms  bigint not null,
  created_ms       bigint not null,
  sent_ms          bigint,
  last_error       text
);
create index notifications_due on notifications (next_attempt_ms) where status = 'pending';
create index notifications_tenant on notifications (tenant_id, id);

-- Who rejected a hold by hand, if anyone.
alter table intents add column rejected_by text;
`,
  },
  {
    id: "003_execution_search",
    sql: `
-- How far reconcile has searched the chain for this intent's Safe transaction (docs/adr/0006).
-- Providers cap log queries, so a long search takes several reads and continues from here.
alter table intents add column searched_block numeric(78, 0);
`,
  },
  {
    id: "004_screening_onboarding",
    sql: `
-- Every sanctions list we ever used, by the hash of the exact file (docs/adr/0008).
create table sanctions_lists (
  sha256      text primary key check (sha256 ~ '^[0-9a-f]{64}$'),
  source      text not null,
  published   text not null,
  records     integer not null,
  addresses   text[] not null,
  fetched_ms  bigint not null
);
create table sanctions_state (
  source           text primary key,
  sha256           text references sanctions_lists(sha256),
  checked_ms       bigint,
  next_attempt_ms  bigint not null,
  last_error       text
);
insert into sanctions_state (source, next_attempt_ms) values ('ofac-sdn', 0);

-- Agent onboarding (D43, docs/adr/0009): proposed, both keys proven, Safe deployed, active.
create table agent_onboardings (
  tenant_id         text not null references tenants(id),
  onboarding_id     text not null,
  agent_id          text not null,
  chain_id          integer not null,
  agent_address     text not null check (agent_address ~ '^0x[0-9a-f]{40}$'),
  backup_address    text not null check (backup_address ~ '^0x[0-9a-f]{40}$'),
  engine_address    text not null check (engine_address ~ '^0x[0-9a-f]{40}$'),
  salt_nonce        numeric(78, 0) not null,
  safe              text not null check (safe ~ '^0x[0-9a-f]{40}$'),
  status            text not null check (status in ('awaiting_proofs', 'deploying', 'active', 'cancelled', 'expired', 'failed')),
  proposed_by       text not null,
  created_ms        bigint not null,
  expires_ms        bigint not null,
  agent_signature   text,
  backup_signature  text,
  deploy_tx_hash    text,
  attempts          integer not null default 0,
  next_attempt_ms   bigint,
  last_error        text,
  resolved_ms       bigint,
  primary key (tenant_id, onboarding_id)
);
create unique index agent_onboardings_one_open on agent_onboardings (tenant_id, agent_id) where status in ('awaiting_proofs', 'deploying');
create index agent_onboardings_due on agent_onboardings (next_attempt_ms) where status = 'deploying';

-- The client's recovery key, when we deployed the Safe.
alter table agents add column backup_address text;
`,
  },
];

/**
 * Applies pending migrations. Safe to run concurrently: an advisory lock makes other
 * runners wait, and each migration commits together with its record.
 */
export async function migrate(pool: Pool): Promise<string[]> {
  const client = await pool.connect();
  const applied: string[] = [];
  try {
    await client.query("select pg_advisory_lock(hashtext('agent-compliance:migrations'))");
    await client.query("create table if not exists schema_migrations (id text primary key, applied_at timestamptz not null default now())");
    const done = new Set((await client.query<{ id: string }>("select id from schema_migrations")).rows.map((r) => r.id));
    for (const migration of MIGRATIONS) {
      if (done.has(migration.id)) continue;
      await client.query("begin");
      try {
        await client.query(migration.sql);
        await client.query("insert into schema_migrations (id) values ($1)", [migration.id]);
        await client.query("commit");
      } catch (error) {
        await client.query("rollback");
        throw error;
      }
      applied.push(migration.id);
    }
  } finally {
    // The lock is released with the session anyway; a failed unlock must not hide the real error.
    /* v8 ignore next */
    await client.query("select pg_advisory_unlock(hashtext('agent-compliance:migrations'))").catch(() => undefined);
    client.release();
  }
  return applied;
}
