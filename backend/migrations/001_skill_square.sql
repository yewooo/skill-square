create schema if not exists skill_square authorization agent;

create table if not exists skill_square.app_users (
  id bigint generated always as identity primary key,
  external_user_id text not null,
  identity_source text not null default 'oidc',
  email text,
  display_name text not null,
  role text not null default 'user',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint app_users_external_identity_key unique (identity_source, external_user_id),
  constraint app_users_role_check check (role in ('user', 'admin'))
);

create table if not exists skill_square.submissions (
  id bigint generated always as identity primary key,
  public_id text not null unique,
  submitter_id bigint not null references skill_square.app_users(id),
  title text not null,
  description text not null default '',
  category text not null default '其他',
  license text not null default '未声明',
  version text not null default '0.1.0',
  source_type text not null,
  source_url text,
  source_subpath text,
  original_filename text,
  archive_path text,
  artifact_sha256 text,
  file_size_bytes bigint,
  skill_type text not null default 'instruction_only',
  status text not null default 'draft',
  metadata jsonb not null default '{}'::jsonb,
  scan_summary jsonb not null default '{}'::jsonb,
  submitted_at timestamptz,
  reviewed_at timestamptz,
  published_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint submissions_source_type_check check (source_type in ('repository', 'zip')),
  constraint submissions_skill_type_check check (skill_type in ('instruction_only', 'resource_enhanced', 'scripted')),
  constraint submissions_status_check check (status in ('draft', 'pending_review', 'changes_requested', 'approved', 'rejected', 'withdrawn')),
  constraint submissions_file_size_check check (file_size_bytes is null or file_size_bytes >= 0),
  constraint submissions_source_payload_check check (
    (source_type = 'repository' and source_url is not null)
    or (source_type = 'zip' and archive_path is not null and original_filename is not null)
  )
);

create table if not exists skill_square.submission_files (
  id bigint generated always as identity primary key,
  submission_id bigint not null references skill_square.submissions(id) on delete cascade,
  path text not null,
  size_bytes bigint not null default 0,
  sha256 text,
  media_type text,
  file_kind text not null default 'other',
  is_executable boolean not null default false,
  created_at timestamptz not null default now(),
  constraint submission_files_path_key unique (submission_id, path),
  constraint submission_files_size_check check (size_bytes >= 0),
  constraint submission_files_kind_check check (file_kind in ('skill', 'script', 'reference', 'asset', 'dependency', 'other'))
);

create table if not exists skill_square.reviews (
  id bigint generated always as identity primary key,
  submission_id bigint not null references skill_square.submissions(id) on delete cascade,
  reviewer_id bigint not null references skill_square.app_users(id),
  decision text not null,
  comment text not null,
  created_at timestamptz not null default now(),
  constraint reviews_decision_check check (decision in ('approve', 'reject', 'request_changes')),
  constraint reviews_comment_check check (length(btrim(comment)) > 0)
);

create index if not exists submissions_submitter_id_idx on skill_square.submissions (submitter_id);
create index if not exists submission_files_submission_id_idx on skill_square.submission_files (submission_id);
create index if not exists reviews_submission_id_created_idx on skill_square.reviews (submission_id, created_at desc);
create index if not exists reviews_reviewer_id_idx on skill_square.reviews (reviewer_id);
create index if not exists submissions_pending_queue_idx on skill_square.submissions (submitted_at, id) where status = 'pending_review';
create index if not exists submissions_status_updated_idx on skill_square.submissions (status, updated_at desc);
create unique index if not exists submissions_active_repo_unique_idx
  on skill_square.submissions (source_url, coalesce(source_subpath, ''))
  where source_type = 'repository' and status in ('draft', 'pending_review', 'changes_requested', 'approved');
create unique index if not exists submissions_active_artifact_unique_idx
  on skill_square.submissions (artifact_sha256)
  where artifact_sha256 is not null and status in ('draft', 'pending_review', 'changes_requested', 'approved');

create or replace function skill_square.touch_updated_at()
returns trigger language plpgsql as $$
begin
  new.updated_at = now();
  return new;
end;
$$;

drop trigger if exists app_users_touch_updated_at on skill_square.app_users;
create trigger app_users_touch_updated_at before update on skill_square.app_users
for each row execute function skill_square.touch_updated_at();

drop trigger if exists submissions_touch_updated_at on skill_square.submissions;
create trigger submissions_touch_updated_at before update on skill_square.submissions
for each row execute function skill_square.touch_updated_at();
