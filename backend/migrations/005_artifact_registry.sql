create table if not exists skill_square.skills (
  id bigint generated always as identity primary key,
  public_id text not null unique,
  slug text not null unique,
  display_name text not null,
  description text not null default '',
  category text not null default '其他',
  license text not null default '未声明',
  publisher_id bigint not null references skill_square.app_users(id),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint skills_slug_check check (slug ~ '^[a-z0-9]+(?:-[a-z0-9]+)*$')
);

create table if not exists skill_square.skill_artifact_versions (
  id bigint generated always as identity primary key,
  public_id text not null unique,
  skill_id bigint not null references skill_square.skills(id),
  submission_id bigint not null unique references skill_square.submissions(id),
  version text not null,
  source_type text not null,
  source_url text,
  source_subpath text,
  source_commit_sha text,
  source_artifact_path text not null,
  published_artifact_path text not null,
  source_artifact_sha256 text not null,
  published_artifact_sha256 text not null,
  normalized_manifest_sha256 text not null,
  requested_capabilities_sha256 text not null,
  artifact_size_bytes bigint not null,
  normalized_manifest jsonb not null,
  runtime_policy text not null,
  distribution_status text not null default 'published',
  revocation_status text not null default 'active',
  download_count bigint not null default 0,
  derived_from_artifact_version_id bigint references skill_square.skill_artifact_versions(id),
  published_at timestamptz not null default now(),
  unpublished_at timestamptz,
  revoked_at timestamptz,
  created_at timestamptz not null default now(),
  constraint skill_artifact_versions_skill_version_key unique (skill_id, version),
  constraint skill_artifact_versions_source_type_check check (source_type in ('repository', 'zip', 'creator')),
  constraint skill_artifact_versions_runtime_policy_check check (
    runtime_policy in ('instruction_only_allowed', 'resources_read_only_allowed', 'script_execution_blocked', 'artifact_blocked')
  ),
  constraint skill_artifact_versions_distribution_check check (distribution_status in ('published', 'unpublished')),
  constraint skill_artifact_versions_revocation_check check (revocation_status in ('active', 'security_revoked', 'artifact_compromised')),
  constraint skill_artifact_versions_size_check check (artifact_size_bytes > 0),
  constraint skill_artifact_versions_download_count_check check (download_count >= 0),
  constraint skill_artifact_versions_sha_check check (
    source_artifact_sha256 ~ '^[0-9a-f]{64}$'
    and published_artifact_sha256 ~ '^[0-9a-f]{64}$'
    and normalized_manifest_sha256 ~ '^[0-9a-f]{64}$'
    and requested_capabilities_sha256 ~ '^[0-9a-f]{64}$'
  )
);

create table if not exists skill_square.skill_files (
  id bigint generated always as identity primary key,
  artifact_version_id bigint not null references skill_square.skill_artifact_versions(id) on delete cascade,
  path text not null,
  normalized_path text not null,
  size_bytes bigint not null,
  sha256 text not null,
  media_type text not null,
  file_kind text not null default 'other',
  is_executable boolean not null default false,
  created_at timestamptz not null default now(),
  constraint skill_files_version_path_key unique (artifact_version_id, path),
  constraint skill_files_version_normalized_path_key unique (artifact_version_id, normalized_path),
  constraint skill_files_size_check check (size_bytes >= 0),
  constraint skill_files_sha_check check (sha256 ~ '^[0-9a-f]{64}$'),
  constraint skill_files_kind_check check (file_kind in ('skill', 'script', 'reference', 'asset', 'dependency', 'other'))
);

create index if not exists skills_publisher_idx on skill_square.skills (publisher_id);
create index if not exists skills_category_idx on skill_square.skills (category);
create index if not exists skills_search_idx on skill_square.skills
  using gin (to_tsvector('simple', coalesce(display_name, '') || ' ' || coalesce(description, '') || ' ' || coalesce(slug, '')));
create index if not exists artifact_versions_public_catalog_idx on skill_square.skill_artifact_versions
  (skill_id, published_at desc) where distribution_status = 'published' and revocation_status = 'active';
create index if not exists artifact_versions_digest_idx on skill_square.skill_artifact_versions (published_artifact_sha256);
create index if not exists skill_files_version_idx on skill_square.skill_files (artifact_version_id, path);

drop trigger if exists skills_touch_updated_at on skill_square.skills;
create trigger skills_touch_updated_at before update on skill_square.skills
for each row execute function skill_square.touch_updated_at();
