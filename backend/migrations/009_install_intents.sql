create table if not exists skill_square.integration_assertion_jtis (
  client_id text not null,
  jti_hash text not null,
  expires_at timestamptz not null,
  created_at timestamptz not null default now(),
  primary key (client_id, jti_hash)
);

create index if not exists integration_assertion_jtis_expiry_idx
  on skill_square.integration_assertion_jtis (expires_at);

create table if not exists skill_square.integration_access_tokens (
  token_hash text primary key,
  client_id text not null,
  scopes text not null,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  revoked_at timestamptz
);

create index if not exists integration_access_tokens_expiry_idx
  on skill_square.integration_access_tokens (expires_at);

create table if not exists skill_square.install_intents (
  id text primary key,
  intent_token_hash text not null unique,
  idempotency_key_hash text not null,
  created_by_app_user_id bigint not null references skill_square.app_users(id),
  artifact_version_id bigint not null references skill_square.skill_artifact_versions(id),
  requested_agent_client_id text not null,
  square_return_path text not null default '/',
  status text not null default 'created',
  bound_agent_client_id text,
  resolution_id text unique,
  frozen_skill_id text,
  frozen_artifact_version_id text,
  frozen_published_artifact_digest text,
  frozen_normalized_manifest_digest text,
  frozen_runtime_policy text,
  frozen_requested_capabilities_digest text,
  resolution_payload_digest text,
  frozen_manifest jsonb,
  consume_idempotency_key_hash text,
  consent_confirmed_at timestamptz,
  agent_policy_revision text,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  resolved_at timestamptz,
  consumed_at timestamptz,
  cancelled_at timestamptz,
  revoked_at timestamptz,
  constraint install_intents_status_check check (
    status in ('created', 'resolved', 'consumed', 'cancelled', 'expired', 'revoked')
  ),
  constraint install_intents_create_idempotency_key unique (
    created_by_app_user_id, artifact_version_id, requested_agent_client_id, idempotency_key_hash
  )
);

create index if not exists install_intents_expiry_idx
  on skill_square.install_intents (expires_at);

create index if not exists install_intents_artifact_status_idx
  on skill_square.install_intents (artifact_version_id, status, created_at desc);

create table if not exists skill_square.download_grants (
  id text primary key,
  resolution_id text not null references skill_square.install_intents(resolution_id) on delete cascade,
  client_id text not null,
  artifact_version_id bigint not null references skill_square.skill_artifact_versions(id),
  published_artifact_digest text not null,
  ticket_hash text not null unique,
  idempotency_key_hash text not null,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  last_downloaded_at timestamptz,
  download_count integer not null default 0,
  constraint download_grants_idempotency_key unique (resolution_id, client_id, idempotency_key_hash),
  constraint download_grants_download_count_check check (download_count >= 0)
);

create index if not exists download_grants_expiry_idx
  on skill_square.download_grants (expires_at);

create table if not exists skill_square.integration_audit_events (
  id bigint generated always as identity primary key,
  event_type text not null,
  actor_type text not null,
  actor_id_hash text,
  client_id text,
  skill_id text,
  artifact_version_id text,
  intent_id text,
  resolution_id text,
  result text not null,
  reason_code text,
  created_at timestamptz not null default now()
);

create index if not exists integration_audit_events_created_idx
  on skill_square.integration_audit_events (created_at desc);

create index if not exists integration_audit_events_resolution_idx
  on skill_square.integration_audit_events (resolution_id, created_at desc);
