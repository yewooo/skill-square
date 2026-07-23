alter table skill_square.submissions
  drop constraint if exists submissions_s3_reference_complete;
alter table skill_square.submissions
  add constraint submissions_s3_reference_complete check (
    archive_storage_provider is distinct from 's3'
    or (
      archive_bucket is not null and archive_bucket <> ''
      and archive_object_key is not null and archive_object_key <> ''
      and archive_version_id is not null and archive_version_id <> ''
      and archive_path = 's3://' || archive_bucket || '/' || archive_object_key
    )
  );

alter table skill_square.skill_artifact_versions
  drop constraint if exists artifact_versions_source_s3_reference_complete;
alter table skill_square.skill_artifact_versions
  add constraint artifact_versions_source_s3_reference_complete check (
    source_storage_provider is distinct from 's3'
    or (
      coalesce(source_bucket, '') <> '' and coalesce(source_object_key, '') <> ''
      and coalesce(source_version_id, '') <> ''
      and source_artifact_path = 's3://' || source_bucket || '/' || source_object_key
    )
  );

alter table skill_square.skill_artifact_versions
  drop constraint if exists artifact_versions_published_s3_reference_complete;
alter table skill_square.skill_artifact_versions
  add constraint artifact_versions_published_s3_reference_complete check (
    published_storage_provider is distinct from 's3'
    or (
      coalesce(published_bucket, '') <> '' and coalesce(published_object_key, '') <> ''
      and coalesce(published_version_id, '') <> ''
      and published_artifact_path = 's3://' || published_bucket || '/' || published_object_key
    )
  );

create table if not exists skill_square.storage_objects (
  id bigserial primary key,
  object_kind text not null check (object_kind in ('submission', 'published_artifact', 'user_file', 'runtime_artifact')),
  provider text not null check (provider in ('local', 's3')),
  bucket text not null default '',
  object_key text not null,
  version_id text not null default '',
  sha256 text not null check (sha256 ~ '^[0-9a-f]{64}$'),
  size_bytes bigint not null check (size_bytes >= 0),
  state text not null default 'pending' check (
    state in ('pending', 'uploaded', 'verified', 'ready', 'deleting', 'deleted', 'failed', 'orphaned')
  ),
  last_error text,
  retry_count integer not null default 0 check (retry_count >= 0),
  delete_after timestamptz,
  last_verified_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  deleted_at timestamptz,
  unique (provider, bucket, object_key, version_id),
  check (provider <> 's3' or (bucket <> '' and version_id <> ''))
);

create table if not exists skill_square.storage_object_bindings (
  id bigserial primary key,
  storage_object_id bigint not null references skill_square.storage_objects(id) on delete cascade,
  owner_type text not null check (owner_type in ('submission', 'artifact_version')),
  owner_id bigint not null,
  owner_public_id text not null,
  created_at timestamptz not null default now(),
  unique (storage_object_id, owner_type, owner_id)
);

create table if not exists skill_square.storage_object_jobs (
  id bigserial primary key,
  storage_object_id bigint not null references skill_square.storage_objects(id) on delete cascade,
  operation text not null check (operation in ('verify', 'delete', 'reconcile')),
  status text not null default 'pending' check (status in ('pending', 'running', 'completed', 'failed')),
  attempts integer not null default 0 check (attempts >= 0),
  next_attempt_at timestamptz not null default now(),
  last_error text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create unique index if not exists storage_object_jobs_active_unique
  on skill_square.storage_object_jobs (storage_object_id, operation)
  where status in ('pending', 'running');

create index if not exists storage_objects_state_updated_idx
  on skill_square.storage_objects (state, updated_at);
create index if not exists storage_objects_delete_after_idx
  on skill_square.storage_objects (delete_after)
  where delete_after is not null and state not in ('deleted', 'deleting');
create index if not exists storage_object_jobs_due_idx
  on skill_square.storage_object_jobs (status, next_attempt_at);

insert into skill_square.storage_objects (
  object_kind, provider, bucket, object_key, version_id, sha256, size_bytes,
  state, last_verified_at
)
select 'submission', archive_storage_provider, coalesce(archive_bucket, ''), archive_object_key,
       coalesce(archive_version_id, ''), artifact_sha256, file_size_bytes, 'ready', now()
from skill_square.submissions
where archive_storage_provider is not null
  and archive_object_key is not null
  and artifact_sha256 ~ '^[0-9a-f]{64}$'
on conflict (provider, bucket, object_key, version_id) do update
set sha256 = excluded.sha256,
    size_bytes = excluded.size_bytes,
    state = case when skill_square.storage_objects.state = 'deleted' then 'deleted' else 'ready' end,
    last_verified_at = now(),
    updated_at = now();

insert into skill_square.storage_object_bindings (
  storage_object_id, owner_type, owner_id, owner_public_id
)
select o.id, 'submission', s.id, s.public_id
from skill_square.submissions s
join skill_square.storage_objects o
  on o.provider = s.archive_storage_provider
 and o.bucket = coalesce(s.archive_bucket, '')
 and o.object_key = s.archive_object_key
 and o.version_id = coalesce(s.archive_version_id, '')
where s.archive_object_key is not null
on conflict (storage_object_id, owner_type, owner_id) do nothing;

insert into skill_square.storage_objects (
  object_kind, provider, bucket, object_key, version_id, sha256, size_bytes,
  state, last_verified_at
)
select 'published_artifact', published_storage_provider, coalesce(published_bucket, ''),
       published_object_key, coalesce(published_version_id, ''), published_artifact_sha256,
       artifact_size_bytes, 'ready', now()
from skill_square.skill_artifact_versions
where published_object_key is not null
  and published_artifact_sha256 ~ '^[0-9a-f]{64}$'
on conflict (provider, bucket, object_key, version_id) do update
set sha256 = excluded.sha256,
    size_bytes = excluded.size_bytes,
    state = case when skill_square.storage_objects.state = 'deleted' then 'deleted' else 'ready' end,
    last_verified_at = now(),
    updated_at = now();

insert into skill_square.storage_object_bindings (
  storage_object_id, owner_type, owner_id, owner_public_id
)
select o.id, 'artifact_version', v.id, v.public_id
from skill_square.skill_artifact_versions v
join skill_square.storage_objects o
  on o.provider = v.published_storage_provider
 and o.bucket = coalesce(v.published_bucket, '')
 and o.object_key = v.published_object_key
 and o.version_id = coalesce(v.published_version_id, '')
where v.published_object_key is not null
on conflict (storage_object_id, owner_type, owner_id) do nothing;
