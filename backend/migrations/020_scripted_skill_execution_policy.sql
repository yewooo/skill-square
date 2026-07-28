-- Split content installation from executable entrypoint approval.
-- This migration is intentionally additive: runtime_policy remains a checked
-- compatibility projection while Agent moves to the three explicit fields.

alter table skill_square.skill_artifact_versions
  add column if not exists install_policy text not null default 'install_allowed',
  add column if not exists content_mode text not null default 'instruction_only',
  add column if not exists execution_policy text not null default 'not_applicable',
  add column if not exists execution_profile_id text,
  add column if not exists execution_profile_digest text;

update skill_square.skill_artifact_versions
set
  install_policy = case
    when runtime_policy = 'artifact_blocked' then 'install_blocked'
    else 'install_allowed'
  end,
  content_mode = case
    when runtime_policy in ('script_execution_blocked', 'sandboxed_script_allowed')
      or coalesce((normalized_manifest #>> '{classification,contains_scripts}')::boolean, false)
      then 'resources_with_scripts'
    when runtime_policy = 'resources_read_only_allowed'
      then 'resources_read_only'
    else 'instruction_only'
  end,
  execution_policy = case
    when runtime_policy = 'artifact_blocked' then 'blocked'
    when runtime_policy in ('script_execution_blocked', 'sandboxed_script_allowed')
      then 'review_required'
    else 'not_applicable'
  end,
  runtime_policy = case
    when runtime_policy = 'sandboxed_script_allowed' then 'script_execution_blocked'
    else runtime_policy
  end,
  execution_profile_id = null,
  execution_profile_digest = null;

alter table skill_square.skill_artifact_versions
  drop constraint if exists skill_artifact_versions_runtime_policy_check,
  drop constraint if exists skill_artifact_versions_install_policy_check,
  drop constraint if exists skill_artifact_versions_content_mode_check,
  drop constraint if exists skill_artifact_versions_execution_policy_check,
  drop constraint if exists skill_artifact_versions_execution_profile_digest_check,
  drop constraint if exists skill_artifact_versions_policy_consistency_check;

alter table skill_square.skill_artifact_versions
  add constraint skill_artifact_versions_runtime_policy_check check (
    runtime_policy in (
      'instruction_only_allowed',
      'resources_read_only_allowed',
      'script_execution_blocked',
      'sandboxed_script_allowed',
      'artifact_blocked'
    )
  ),
  add constraint skill_artifact_versions_install_policy_check check (
    install_policy in ('install_allowed', 'install_blocked')
  ),
  add constraint skill_artifact_versions_content_mode_check check (
    content_mode in ('instruction_only', 'resources_read_only', 'resources_with_scripts')
  ),
  add constraint skill_artifact_versions_execution_policy_check check (
    execution_policy in ('not_applicable', 'blocked', 'review_required', 'sandboxed_allowed')
  ),
  add constraint skill_artifact_versions_execution_profile_digest_check check (
    execution_profile_digest is null
    or execution_profile_digest ~ '^[0-9a-f]{64}$'
  ),
  add constraint skill_artifact_versions_policy_consistency_check check (
    (
      install_policy = 'install_blocked'
      and execution_policy = 'blocked'
      and runtime_policy = 'artifact_blocked'
      and execution_profile_id is null
      and execution_profile_digest is null
    )
    or (
      install_policy = 'install_allowed'
      and content_mode = 'instruction_only'
      and execution_policy = 'not_applicable'
      and runtime_policy = 'instruction_only_allowed'
      and execution_profile_id is null
      and execution_profile_digest is null
    )
    or (
      install_policy = 'install_allowed'
      and content_mode = 'resources_read_only'
      and execution_policy = 'not_applicable'
      and runtime_policy = 'resources_read_only_allowed'
      and execution_profile_id is null
      and execution_profile_digest is null
    )
    or (
      install_policy = 'install_allowed'
      and content_mode = 'resources_with_scripts'
      and execution_policy in ('blocked', 'review_required')
      and runtime_policy = 'script_execution_blocked'
      and execution_profile_id is null
      and execution_profile_digest is null
    )
    or (
      install_policy = 'install_allowed'
      and content_mode = 'resources_with_scripts'
      and execution_policy = 'sandboxed_allowed'
      and runtime_policy = 'sandboxed_script_allowed'
      and execution_profile_id is not null
      and execution_profile_digest is not null
    )
  );

create table if not exists skill_square.skill_execution_profiles (
  id bigint generated always as identity primary key,
  public_id text not null unique,
  artifact_version_id bigint not null references skill_square.skill_artifact_versions(id) on delete cascade,
  schema_version text not null,
  approval_revision text not null,
  profile jsonb not null,
  profile_sha256 text not null,
  status text not null default 'active',
  reviewed_by bigint not null references skill_square.app_users(id),
  reviewed_at timestamptz not null,
  superseded_at timestamptz,
  revoked_at timestamptz,
  revocation_reason text,
  created_at timestamptz not null default now(),
  constraint skill_execution_profiles_sha_check check (profile_sha256 ~ '^[0-9a-f]{64}$'),
  constraint skill_execution_profiles_status_check check (
    status in ('active', 'superseded', 'security_revoked')
  ),
  constraint skill_execution_profiles_version_digest_key unique (
    artifact_version_id, profile_sha256
  )
);

create unique index if not exists skill_execution_profiles_active_idx
  on skill_square.skill_execution_profiles (artifact_version_id)
  where status = 'active';

alter table skill_square.skill_files
  add column if not exists file_role text;

alter table skill_square.submission_files
  add column if not exists file_role text;

update skill_square.skill_files
set file_role = case
  when lower(path) = 'skill.md' or lower(path) like '%/skill.md' then 'instruction'
  when lower(path) ~ '(^|/)(requirements\.txt|package\.json|pyproject\.toml|poetry\.lock|package-lock\.json)$'
    then 'dependency_manifest'
  when lower(path) ~ '(^|/)scripts/.*(example_|test_|fixture_).*'
    or lower(path) ~ '(^|/)scripts/.*\.(xml|csv|jsonl)$'
    then 'test_data'
  when file_kind = 'script'
    and lower(path) ~ '(^|/)(main|cli|run|execute|evaluation|evaluate|generate|build)[^/]*\.(py|js|mjs|cjs|ts|sh|bash|zsh)$'
    then 'entrypoint_candidate'
  when file_kind = 'script' then 'helper_module'
  when file_kind = 'reference' then 'reference'
  when file_kind = 'asset' then 'asset'
  when media_type = 'application/octet-stream' then 'blocked_binary'
  else 'reference'
end
where file_role is null;

update skill_square.submission_files
set file_role = case
  when lower(path) = 'skill.md' or lower(path) like '%/skill.md' then 'instruction'
  when lower(path) ~ '(^|/)(requirements\.txt|package\.json|pyproject\.toml|poetry\.lock|package-lock\.json)$'
    then 'dependency_manifest'
  when lower(path) ~ '(^|/)scripts/.*(example_|test_|fixture_).*'
    or lower(path) ~ '(^|/)scripts/.*\.(xml|csv|jsonl)$'
    then 'test_data'
  when file_kind = 'script'
    and lower(path) ~ '(^|/)(main|cli|run|execute|evaluation|evaluate|generate|build)[^/]*\.(py|js|mjs|cjs|ts|sh|bash|zsh)$'
    then 'entrypoint_candidate'
  when file_kind = 'script' then 'helper_module'
  when file_kind = 'reference' then 'reference'
  when file_kind = 'asset' then 'asset'
  when media_type = 'application/octet-stream' then 'blocked_binary'
  else 'reference'
end
where file_role is null;

alter table skill_square.skill_files
  alter column file_role set not null,
  alter column file_role set default 'reference',
  drop constraint if exists skill_files_role_check,
  add constraint skill_files_role_check check (
    file_role in (
      'instruction', 'reference', 'asset', 'dependency_manifest',
      'test_data', 'helper_module', 'entrypoint_candidate', 'blocked_binary'
    )
  );

alter table skill_square.submission_files
  alter column file_role set not null,
  alter column file_role set default 'reference',
  drop constraint if exists submission_files_role_check,
  add constraint submission_files_role_check check (
    file_role in (
      'instruction', 'reference', 'asset', 'dependency_manifest',
      'test_data', 'helper_module', 'entrypoint_candidate', 'blocked_binary'
    )
  );

alter table skill_square.install_intents
  add column if not exists frozen_install_policy text,
  add column if not exists frozen_content_mode text,
  add column if not exists frozen_execution_policy text,
  add column if not exists frozen_execution_profile_id text,
  add column if not exists frozen_execution_profile_digest text,
  add column if not exists frozen_execution_profile jsonb;
