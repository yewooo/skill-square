create table if not exists skill_square.security_scan_runs (
  id bigint generated always as identity primary key,
  public_id text not null unique,
  submission_id bigint not null references skill_square.submissions(id) on delete cascade,
  artifact_sha256 text not null,
  status text not null default 'queued',
  verdict text not null default 'pending',
  risk_level text not null default 'unknown',
  trigger_type text not null,
  policy_version text not null,
  scanner_bundle_digest text not null,
  requested_by_id bigint references skill_square.app_users(id) on delete set null,
  summary jsonb not null default '{}'::jsonb,
  failure_code text,
  failure_message text,
  started_at timestamptz,
  completed_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint security_scan_runs_sha_check check (artifact_sha256 ~ '^[0-9a-f]{64}$'),
  constraint security_scan_runs_status_check check (
    status in ('queued', 'running', 'completed', 'failed', 'stale', 'cancelled')
  ),
  constraint security_scan_runs_verdict_check check (
    verdict in ('pending', 'passed', 'review_required', 'blocked', 'failed')
  ),
  constraint security_scan_runs_risk_check check (
    risk_level in ('unknown', 'info', 'low', 'medium', 'high', 'critical')
  ),
  constraint security_scan_runs_trigger_check check (
    trigger_type in (
      'upload', 'archive_replaced', 'repository_synced', 'resubmitted',
      'admin_rescan', 'migration'
    )
  )
);

create unique index if not exists security_scan_runs_active_artifact_idx
  on skill_square.security_scan_runs (submission_id, artifact_sha256)
  where status in ('queued', 'running');

create index if not exists security_scan_runs_submission_created_idx
  on skill_square.security_scan_runs (submission_id, created_at desc, id desc);

create index if not exists security_scan_runs_status_created_idx
  on skill_square.security_scan_runs (status, created_at);

create table if not exists skill_square.security_scanner_results (
  id bigint generated always as identity primary key,
  scan_run_id bigint not null references skill_square.security_scan_runs(id) on delete cascade,
  scanner text not null,
  scanner_version text not null,
  rules_digest text not null,
  status text not null,
  finding_count integer not null default 0,
  summary jsonb not null default '{}'::jsonb,
  started_at timestamptz not null,
  completed_at timestamptz not null,
  constraint security_scanner_results_run_scanner_key unique (scan_run_id, scanner),
  constraint security_scanner_results_status_check check (
    status in ('passed', 'review_required', 'blocked', 'failed', 'skipped')
  ),
  constraint security_scanner_results_finding_count_check check (finding_count >= 0)
);

create table if not exists skill_square.security_findings (
  id bigint generated always as identity primary key,
  scan_run_id bigint not null references skill_square.security_scan_runs(id) on delete cascade,
  scanner text not null,
  rule_id text not null,
  severity text not null,
  category text not null,
  file_path text,
  line_number integer,
  title text not null,
  evidence_redacted text not null default '',
  remediation text not null default '',
  is_blocking boolean not null default false,
  fingerprint text not null,
  resolution_status text not null default 'open',
  created_at timestamptz not null default now(),
  constraint security_findings_run_fingerprint_key unique (scan_run_id, fingerprint),
  constraint security_findings_severity_check check (
    severity in ('info', 'low', 'medium', 'high', 'critical')
  ),
  constraint security_findings_resolution_check check (
    resolution_status in ('open', 'accepted', 'fixed', 'false_positive')
  ),
  constraint security_findings_line_check check (line_number is null or line_number > 0)
);

create index if not exists security_findings_run_severity_idx
  on skill_square.security_findings (scan_run_id, severity, is_blocking);

create table if not exists skill_square.security_scan_jobs (
  id bigint generated always as identity primary key,
  scan_run_id bigint not null unique references skill_square.security_scan_runs(id) on delete cascade,
  status text not null default 'queued',
  attempts integer not null default 0,
  max_attempts integer not null default 3,
  next_attempt_at timestamptz not null default now(),
  lease_token text,
  lease_expires_at timestamptz,
  last_error text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint security_scan_jobs_status_check check (
    status in ('queued', 'running', 'completed', 'failed', 'cancelled')
  ),
  constraint security_scan_jobs_attempts_check check (
    attempts >= 0 and max_attempts between 1 and 10
  ),
  constraint security_scan_jobs_lease_check check (
    (status = 'running' and lease_token is not null and lease_expires_at is not null)
    or status <> 'running'
  )
);

create index if not exists security_scan_jobs_due_idx
  on skill_square.security_scan_jobs (status, next_attempt_at, id)
  where status in ('queued', 'running');

alter table skill_square.submissions
  add column if not exists security_status text not null default 'not_scanned',
  add column if not exists security_verdict text not null default 'pending',
  add column if not exists security_risk_level text not null default 'unknown',
  add column if not exists security_policy_version text,
  add column if not exists security_scanned_artifact_sha256 text,
  add column if not exists latest_security_scan_run_id bigint references skill_square.security_scan_runs(id) on delete set null;

alter table skill_square.submissions
  drop constraint if exists submissions_security_status_check;
alter table skill_square.submissions
  add constraint submissions_security_status_check check (
    security_status in (
      'not_scanned', 'queued', 'running', 'passed',
      'review_required', 'blocked', 'failed', 'stale'
    )
  );

alter table skill_square.submissions
  drop constraint if exists submissions_security_verdict_check;
alter table skill_square.submissions
  add constraint submissions_security_verdict_check check (
    security_verdict in ('pending', 'passed', 'review_required', 'blocked', 'failed')
  );

alter table skill_square.submissions
  drop constraint if exists submissions_security_risk_check;
alter table skill_square.submissions
  add constraint submissions_security_risk_check check (
    security_risk_level in ('unknown', 'info', 'low', 'medium', 'high', 'critical')
  );

create index if not exists submissions_security_queue_idx
  on skill_square.submissions (security_status, updated_at desc);

alter table skill_square.submission_events
  drop constraint if exists submission_events_type_check;

alter table skill_square.submission_events
  add constraint submission_events_type_check check (
    event_type in (
      'imported', 'created', 'draft_saved', 'updated', 'archive_replaced',
      'submitted', 'resubmitted', 'withdrawn', 'approved', 'rejected',
      'changes_requested', 'unpublished', 'restored', 'deleted',
      'repository_sync_started', 'repository_synced', 'repository_sync_failed',
      'security_scan_queued', 'security_scan_completed', 'security_scan_failed',
      'security_rescan_requested', 'security_revoked'
    )
  );

drop trigger if exists security_scan_runs_touch_updated_at on skill_square.security_scan_runs;
create trigger security_scan_runs_touch_updated_at before update on skill_square.security_scan_runs
for each row execute function skill_square.touch_updated_at();

drop trigger if exists security_scan_jobs_touch_updated_at on skill_square.security_scan_jobs;
create trigger security_scan_jobs_touch_updated_at before update on skill_square.security_scan_jobs
for each row execute function skill_square.touch_updated_at();

insert into skill_square.security_scan_runs (
  public_id, submission_id, artifact_sha256, trigger_type, policy_version,
  scanner_bundle_digest, summary
)
select
  'sec_migration_' || lpad(s.id::text, 12, '0'),
  s.id,
  s.artifact_sha256,
  'migration',
  'skill-security-v2',
  'sha256:48a49f60a2820eedd7e37d0e92e6a8c329bedd5b2ede0b757b568f4514c279bb',
  '{"backfilled":true}'::jsonb
from skill_square.submissions s
where s.artifact_sha256 ~ '^[0-9a-f]{64}$'
  and s.status in ('draft', 'pending_review', 'changes_requested')
  and not exists (
    select 1
    from skill_square.security_scan_runs r
    where r.submission_id = s.id
      and r.artifact_sha256 = s.artifact_sha256
      and r.status in ('queued', 'running')
  )
on conflict (public_id) do nothing;

insert into skill_square.security_scan_jobs (scan_run_id)
select r.id
from skill_square.security_scan_runs r
where r.trigger_type = 'migration'
  and r.status = 'queued'
on conflict (scan_run_id) do nothing;

update skill_square.submissions s
set security_status = 'queued',
    security_verdict = 'pending',
    security_risk_level = 'unknown',
    security_policy_version = r.policy_version,
    latest_security_scan_run_id = r.id
from skill_square.security_scan_runs r
where r.submission_id = s.id
  and r.trigger_type = 'migration'
  and r.status = 'queued'
  and s.artifact_sha256 = r.artifact_sha256;
