alter table skill_square.app_users
  add column if not exists issuer text,
  add column if not exists subject text,
  add column if not exists avatar_url text;

update skill_square.app_users
set issuer = coalesce(issuer, 'urn:skill-square:' || identity_source),
    subject = coalesce(subject, external_user_id)
where issuer is null or subject is null;

-- 旧版 001 迁移包含不认识 OIDC 列的幂等 Demo seed。保留安全的 legacy
-- 默认值，确保升级后的数据库仍能从 001 开始重复执行；运行时代码会为
-- demo 与 oidc 身份显式写入真实 issuer/subject。
alter table skill_square.app_users
  alter column issuer set default 'urn:skill-square:legacy',
  alter column subject set default (
    'legacy_' || substr(md5(random()::text || ':' || clock_timestamp()::text), 1, 24)
  ),
  alter column issuer set not null,
  alter column subject set not null;

create unique index if not exists app_users_issuer_subject_key
  on skill_square.app_users (issuer, subject);

create table if not exists skill_square.oidc_login_transactions (
  state_hash text primary key,
  issuer text not null,
  nonce text not null,
  code_verifier text not null,
  return_to text not null default '/',
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  consumed_at timestamptz
);

create index if not exists oidc_login_transactions_expiry_idx
  on skill_square.oidc_login_transactions (expires_at);

create table if not exists skill_square.web_sessions (
  id text primary key,
  token_hash text not null unique,
  user_id bigint not null references skill_square.app_users(id) on delete cascade,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  last_seen_at timestamptz not null default now(),
  revoked_at timestamptz
);

create index if not exists web_sessions_user_active_idx
  on skill_square.web_sessions (user_id, expires_at desc)
  where revoked_at is null;

create index if not exists web_sessions_expiry_idx
  on skill_square.web_sessions (expires_at);
