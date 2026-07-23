-- Remove only deterministic development seeds. User-created records are retained.
delete from skill_square.creator_projects
where public_id = 'CRT-20260717-DEMO';

delete from skill_square.submissions s
where s.public_id in (
  'SUB-20260716-001',
  'SUB-20260716-002',
  'SUB-20260712-003'
)
and not exists (
  select 1
  from skill_square.skill_artifact_versions v
  where v.submission_id = s.id
);

-- Preserve historical audit foreign keys while making old demo principals
-- anonymous and permanently unusable for authentication.
update skill_square.web_sessions
set revoked_at = coalesce(revoked_at, now())
where user_id in (
  select id from skill_square.app_users where identity_source = 'demo'
);

update skill_square.app_users
set external_user_id = 'disabled-demo-' || id::text,
    identity_source = 'legacy_disabled',
    issuer = 'urn:skill-square:disabled-demo',
    subject = 'legacy-user-' || id::text,
    email = null,
    display_name = '历史账号',
    role = 'user'
where identity_source = 'demo';

alter table skill_square.app_users
  alter column identity_source set default 'oidc';
