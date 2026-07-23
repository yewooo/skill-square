create extension if not exists pg_trgm;

do $$
declare
  trgm_schema text;
begin
  select namespace.nspname into strict trgm_schema
  from pg_extension extension
  join pg_namespace namespace on namespace.oid = extension.extnamespace
  where extension.extname = 'pg_trgm';

  execute format(
    'create index if not exists skills_display_name_trgm_idx on skill_square.skills using gin (display_name %I.gin_trgm_ops)',
    trgm_schema
  );
  execute format(
    'create index if not exists skills_description_trgm_idx on skill_square.skills using gin (description %I.gin_trgm_ops)',
    trgm_schema
  );
  execute format(
    'create index if not exists skills_slug_trgm_idx on skill_square.skills using gin (slug %I.gin_trgm_ops)',
    trgm_schema
  );
  execute format(
    'create index if not exists app_users_display_name_trgm_idx on skill_square.app_users using gin (display_name %I.gin_trgm_ops)',
    trgm_schema
  );
end $$;

create index if not exists skills_license_idx
  on skill_square.skills (license);
create index if not exists artifact_versions_catalog_runtime_idx
  on skill_square.skill_artifact_versions (runtime_policy, published_at desc)
  where distribution_status = 'published' and revocation_status = 'active';
create index if not exists artifact_versions_catalog_source_idx
  on skill_square.skill_artifact_versions (source_type, published_at desc)
  where distribution_status = 'published' and revocation_status = 'active';
create index if not exists artifact_versions_catalog_skill_type_idx
  on skill_square.skill_artifact_versions ((normalized_manifest #>> '{classification,skill_type}'))
  where distribution_status = 'published' and revocation_status = 'active';
