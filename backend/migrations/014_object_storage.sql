alter table skill_square.submissions
  add column if not exists archive_storage_provider text,
  add column if not exists archive_bucket text,
  add column if not exists archive_object_key text,
  add column if not exists archive_version_id text;

update skill_square.submissions
set archive_storage_provider = 'local',
    archive_bucket = '',
    archive_object_key = archive_path,
    archive_version_id = ''
where archive_path is not null
  and archive_storage_provider is null;

alter table skill_square.skill_artifact_versions
  add column if not exists source_storage_provider text,
  add column if not exists source_bucket text,
  add column if not exists source_object_key text,
  add column if not exists source_version_id text,
  add column if not exists published_storage_provider text,
  add column if not exists published_bucket text,
  add column if not exists published_object_key text,
  add column if not exists published_version_id text;

update skill_square.skill_artifact_versions
set source_storage_provider = 'local',
    source_bucket = '',
    source_object_key = source_artifact_path,
    source_version_id = '',
    published_storage_provider = 'local',
    published_bucket = '',
    published_object_key = published_artifact_path,
    published_version_id = ''
where source_storage_provider is null
   or published_storage_provider is null;

alter table skill_square.submissions
  drop constraint if exists submissions_archive_storage_provider_check;
alter table skill_square.submissions
  add constraint submissions_archive_storage_provider_check
  check (archive_storage_provider is null or archive_storage_provider in ('local', 's3'));

alter table skill_square.skill_artifact_versions
  drop constraint if exists skill_artifact_versions_source_storage_provider_check;
alter table skill_square.skill_artifact_versions
  add constraint skill_artifact_versions_source_storage_provider_check
  check (source_storage_provider in ('local', 's3'));

alter table skill_square.skill_artifact_versions
  drop constraint if exists skill_artifact_versions_published_storage_provider_check;
alter table skill_square.skill_artifact_versions
  add constraint skill_artifact_versions_published_storage_provider_check
  check (published_storage_provider in ('local', 's3'));

create index if not exists submissions_archive_object_idx
  on skill_square.submissions (archive_storage_provider, archive_bucket, archive_object_key)
  where archive_object_key is not null;

create unique index if not exists artifact_versions_published_object_idx
  on skill_square.skill_artifact_versions
    (published_storage_provider, published_bucket, published_object_key);
