create table if not exists skill_square.creator_projects (
  id bigint generated always as identity primary key,
  public_id text not null unique,
  owner_id bigint not null references skill_square.app_users(id) on delete cascade,
  slug text not null,
  display_name text not null,
  description text not null,
  category text not null default '其他',
  license text not null default 'MIT',
  compatibility text not null default '',
  template_type text not null,
  status text not null default 'draft',
  revision integer not null default 1,
  metadata jsonb not null default '{}'::jsonb,
  validation_summary jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint creator_projects_owner_slug_key unique (owner_id, slug),
  constraint creator_projects_slug_check check (
    slug ~ '^[a-z0-9]+(-[a-z0-9]+)*$' and length(slug) <= 64
  ),
  constraint creator_projects_template_check check (
    template_type in ('instruction_only', 'reference_workflow', 'scripted_tool', 'enterprise_process')
  ),
  constraint creator_projects_status_check check (
    status in ('draft', 'ready', 'submitted', 'archived')
  ),
  constraint creator_projects_revision_check check (revision > 0),
  constraint creator_projects_display_name_check check (length(btrim(display_name)) between 1 and 120),
  constraint creator_projects_description_check check (length(btrim(description)) between 1 and 1024)
);

create table if not exists skill_square.creator_files (
  id bigint generated always as identity primary key,
  project_id bigint not null references skill_square.creator_projects(id) on delete cascade,
  path text not null,
  file_kind text not null default 'other',
  mime_type text not null default 'text/plain',
  size_bytes bigint not null default 0,
  sha256 text,
  text_content text,
  source text not null default 'user',
  revision integer not null default 1,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint creator_files_project_path_key unique (project_id, path),
  constraint creator_files_kind_check check (file_kind in ('skill', 'script', 'reference', 'asset', 'other')),
  constraint creator_files_source_check check (source in ('template', 'user', 'generated')),
  constraint creator_files_size_check check (size_bytes >= 0),
  constraint creator_files_revision_check check (revision > 0),
  constraint creator_files_path_check check (
    length(path) between 1 and 500
    and left(path, 1) <> '/'
    and path !~ '(^|/)\.\.(/|$)'
  )
);

create index if not exists creator_projects_owner_status_updated_idx
  on skill_square.creator_projects (owner_id, status, updated_at desc);

create index if not exists creator_files_project_id_idx
  on skill_square.creator_files (project_id);

drop trigger if exists creator_projects_touch_updated_at on skill_square.creator_projects;
create trigger creator_projects_touch_updated_at before update on skill_square.creator_projects
for each row execute function skill_square.touch_updated_at();

drop trigger if exists creator_files_touch_updated_at on skill_square.creator_files;
create trigger creator_files_touch_updated_at before update on skill_square.creator_files
for each row execute function skill_square.touch_updated_at();
