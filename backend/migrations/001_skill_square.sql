create schema if not exists skill_square authorization agent;

create table if not exists skill_square.app_users (
  id bigint generated always as identity primary key,
  external_user_id text not null,
  identity_source text not null default 'demo',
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

insert into skill_square.app_users (external_user_id, identity_source, email, display_name, role)
values
  ('demo-user', 'demo', 'demo.user@skillsquare.local', '演示用户', 'user'),
  ('demo-admin', 'demo', 'admin@skillsquare.local', '审核管理员', 'admin')
on conflict (identity_source, external_user_id) do update
set email = excluded.email, display_name = excluded.display_name, role = excluded.role;

insert into skill_square.submissions (
  public_id, submitter_id, title, description, category, license, version,
  source_type, original_filename, archive_path, artifact_sha256, file_size_bytes,
  skill_type, status, metadata, scan_summary, submitted_at
)
select
  'SUB-20260716-001', u.id, '深度研究工具包',
  '自动化网页检索、抓取与分析，生成可追溯研究报告的工具包。',
  '数据分析', 'MIT', '0.9.0', 'zip', 'research-toolkit.zip',
  'storage/submissions/SUB-20260716-001/research-toolkit.zip',
  'demo-research-toolkit-sha256', 1887436, 'scripted', 'pending_review',
  '{"name":"deep-research-toolkit","declared_permissions":["network","file_read","shell"]}'::jsonb,
  '{"skill_md":true,"file_count":12,"script_count":3,"reference_count":4,"asset_count":2,"network_access":"review","env_vars":1,"dangerous_commands":0,"dependencies":["Python >=3.10","requests","beautifulsoup4"]}'::jsonb,
  now() - interval '2 hours'
from skill_square.app_users u
where u.identity_source = 'demo' and u.external_user_id = 'demo-user'
on conflict (public_id) do nothing;

insert into skill_square.submission_files (submission_id, path, size_bytes, file_kind, is_executable)
select s.id, f.path, f.size_bytes, f.file_kind, f.is_executable
from skill_square.submissions s
cross join (values
  ('SKILL.md', 4860::bigint, 'skill', false),
  ('scripts/search.py', 9120::bigint, 'script', true),
  ('scripts/report.py', 7420::bigint, 'script', true),
  ('scripts/validate.py', 3220::bigint, 'script', true),
  ('references/method.md', 8120::bigint, 'reference', false),
  ('references/sources.md', 3200::bigint, 'reference', false),
  ('references/citations.md', 2310::bigint, 'reference', false),
  ('references/output.md', 1840::bigint, 'reference', false),
  ('assets/template.md', 1230::bigint, 'asset', false),
  ('assets/schema.json', 2230::bigint, 'asset', false),
  ('requirements.txt', 48::bigint, 'dependency', false),
  ('README.md', 1360::bigint, 'other', false)
) as f(path, size_bytes, file_kind, is_executable)
where s.public_id = 'SUB-20260716-001'
on conflict (submission_id, path) do nothing;

insert into skill_square.submissions (
  public_id, submitter_id, title, description, category, license, version,
  source_type, source_url, skill_type, status, metadata, scan_summary, submitted_at
)
select
  'SUB-20260716-002', u.id, '数据清洗脚本集', '数据清洗与格式转换的脚本集合。',
  '数据分析', 'Apache-2.0', '0.2.1', 'repository',
  'https://github.com/data-mind-lab/clean-scripts', 'scripted', 'draft',
  '{}'::jsonb, '{}'::jsonb, null
from skill_square.app_users u
where u.identity_source = 'demo' and u.external_user_id = 'demo-user'
on conflict (public_id) do nothing;

insert into skill_square.submissions (
  public_id, submitter_id, title, description, category, license, version,
  source_type, source_url, skill_type, status, metadata, scan_summary, submitted_at, reviewed_at
)
select
  'SUB-20260712-003', u.id, '报告生成助手', '生成结构化报告的写作 Skill。',
  '内容创作', 'MIT', '0.1.0', 'repository',
  'https://github.com/write-verse/report-generator', 'instruction_only', 'rejected',
  '{}'::jsonb, '{}'::jsonb, now() - interval '4 days', now() - interval '3 days'
from skill_square.app_users u
where u.identity_source = 'demo' and u.external_user_id = 'demo-user'
on conflict (public_id) do nothing;
