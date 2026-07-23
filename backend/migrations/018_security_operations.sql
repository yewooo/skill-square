alter table skill_square.security_scan_runs
  drop constraint if exists security_scan_runs_trigger_check;

alter table skill_square.security_scan_runs
  add constraint security_scan_runs_trigger_check check (
    trigger_type in (
      'upload', 'archive_replaced', 'repository_synced', 'resubmitted',
      'admin_rescan', 'migration', 'scheduled_rescan', 'provenance_update'
    )
  );

create table if not exists skill_square.security_scan_artifacts (
  id bigint generated always as identity primary key,
  scan_run_id bigint not null references skill_square.security_scan_runs(id) on delete cascade,
  scanner text not null,
  artifact_type text not null,
  media_type text not null,
  storage_provider text not null,
  bucket text not null default '',
  object_key text not null,
  version_id text not null default '',
  sha256 text not null,
  size_bytes bigint not null,
  created_at timestamptz not null default now(),
  constraint security_scan_artifacts_run_type_key unique (
    scan_run_id, scanner, artifact_type
  ),
  constraint security_scan_artifacts_sha_check check (sha256 ~ '^[0-9a-f]{64}$'),
  constraint security_scan_artifacts_size_check check (size_bytes > 0),
  constraint security_scan_artifacts_provider_check check (
    storage_provider in ('local', 's3')
  )
);

create table if not exists skill_square.security_attestations (
  id bigint generated always as identity primary key,
  public_id text not null unique,
  submission_id bigint not null references skill_square.submissions(id) on delete cascade,
  artifact_sha256 text not null,
  attestation_type text not null,
  verification_status text not null default 'pending',
  verifier text not null,
  verifier_version text not null,
  bundle_sha256 text not null,
  bundle jsonb not null,
  verified_identity text,
  verified_issuer text,
  verification_summary jsonb not null default '{}'::jsonb,
  failure_code text,
  failure_message text,
  created_by_id bigint references skill_square.app_users(id) on delete set null,
  verified_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint security_attestations_artifact_type_key unique (
    submission_id, artifact_sha256, attestation_type
  ),
  constraint security_attestations_sha_check check (
    artifact_sha256 ~ '^[0-9a-f]{64}$'
    and bundle_sha256 ~ '^[0-9a-f]{64}$'
  ),
  constraint security_attestations_type_check check (
    attestation_type in ('cosign_bundle', 'slsa_provenance')
  ),
  constraint security_attestations_status_check check (
    verification_status in ('pending', 'verified', 'failed')
  )
);

create index if not exists security_attestations_submission_idx
  on skill_square.security_attestations (submission_id, created_at desc);

create table if not exists skill_square.security_dynamic_analysis_requests (
  id bigint generated always as identity primary key,
  public_id text not null unique,
  submission_id bigint not null references skill_square.submissions(id) on delete cascade,
  artifact_sha256 text not null,
  status text not null default 'requested',
  required_isolation text not null default 'container',
  runner text not null default 'opensandbox',
  claimed_by_client_id text,
  policy_version text not null,
  result_summary jsonb not null default '{}'::jsonb,
  failure_code text,
  failure_message text,
  requested_by_id bigint references skill_square.app_users(id) on delete set null,
  attempts integer not null default 0,
  lease_expires_at timestamptz,
  started_at timestamptz,
  completed_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint security_dynamic_analysis_artifact_key unique (
    submission_id, artifact_sha256
  ),
  constraint security_dynamic_analysis_sha_check check (
    artifact_sha256 ~ '^[0-9a-f]{64}$'
  ),
  constraint security_dynamic_analysis_status_check check (
    status in ('requested', 'running', 'completed', 'failed', 'cancelled')
  ),
  constraint security_dynamic_analysis_isolation_check check (
    required_isolation in ('container', 'microvm_class')
  ),
  constraint security_dynamic_analysis_runner_check check (runner = 'opensandbox')
);

alter table skill_square.security_dynamic_analysis_requests
  add column if not exists claimed_by_client_id text,
  add column if not exists attempts integer not null default 0,
  add column if not exists lease_expires_at timestamptz;

create index if not exists security_dynamic_analysis_queue_idx
  on skill_square.security_dynamic_analysis_requests (status, created_at)
  where status in ('requested', 'running');

drop trigger if exists security_attestations_touch_updated_at
  on skill_square.security_attestations;
create trigger security_attestations_touch_updated_at
before update on skill_square.security_attestations
for each row execute function skill_square.touch_updated_at();

drop trigger if exists security_dynamic_analysis_touch_updated_at
  on skill_square.security_dynamic_analysis_requests;
create trigger security_dynamic_analysis_touch_updated_at
before update on skill_square.security_dynamic_analysis_requests
for each row execute function skill_square.touch_updated_at();
