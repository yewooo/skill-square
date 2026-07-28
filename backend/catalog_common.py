from __future__ import annotations


CATALOG_SELECT = """
select
  s.public_id as skill_public_id, s.slug, s.display_name, s.description, s.category, s.license,
  u.external_user_id as publisher_external_id, u.display_name as publisher_name,
  v.public_id as artifact_version_public_id, v.version, v.source_type, v.source_url, v.source_subpath,
  v.source_commit_sha, v.published_artifact_sha256, v.normalized_manifest_sha256,
  v.requested_capabilities_sha256, v.artifact_size_bytes, v.normalized_manifest,
  v.published_artifact_path, v.published_storage_provider, v.published_bucket,
  v.published_object_key, v.published_version_id,
  v.runtime_policy, v.install_policy, v.content_mode, v.execution_policy,
  v.execution_profile_id, v.execution_profile_digest,
  v.distribution_status, v.revocation_status, v.download_count, v.published_at
from skill_square.skills s
join skill_square.app_users u on u.id = s.publisher_id
join lateral (
  select av.* from skill_square.skill_artifact_versions av
  where av.skill_id = s.id and av.distribution_status = 'published' and av.revocation_status = 'active'
  order by av.published_at desc, av.id desc limit 1
) v on true
"""

CATALOG_FACETS_SELECT = f"""
with catalog as (
  {CATALOG_SELECT}
)
select
  coalesce((
    select jsonb_agg(jsonb_build_object('value', value, 'count', item_count) order by item_count desc, value)
    from (
      select category as value, count(*)::integer as item_count
      from catalog group by category
    ) items
  ), '[]'::jsonb) as categories,
  coalesce((
    select jsonb_agg(jsonb_build_object('value', value, 'count', item_count) order by item_count desc, value)
    from (
      select license as value, count(*)::integer as item_count
      from catalog group by license
    ) items
  ), '[]'::jsonb) as licenses,
  coalesce((
    select jsonb_agg(jsonb_build_object('value', value, 'count', item_count) order by item_count desc, value)
    from (
      select normalized_manifest #>> '{{classification,skill_type}}' as value, count(*)::integer as item_count
      from catalog group by normalized_manifest #>> '{{classification,skill_type}}'
    ) items where value is not null
  ), '[]'::jsonb) as skill_types,
  coalesce((
    select jsonb_agg(jsonb_build_object('value', value, 'count', item_count) order by item_count desc, value)
    from (
      select runtime_policy as value, count(*)::integer as item_count
      from catalog group by runtime_policy
    ) items
  ), '[]'::jsonb) as runtime_policies,
  coalesce((
    select jsonb_agg(jsonb_build_object('value', value, 'count', item_count) order by item_count desc, value)
    from (
      select source_type as value, count(*)::integer as item_count
      from catalog group by source_type
    ) items
  ), '[]'::jsonb) as source_types,
  jsonb_build_object(
    'scripted', (select count(*)::integer from catalog where coalesce((normalized_manifest #>> '{{classification,contains_scripts}}')::boolean, false)),
    'network', (select count(*)::integer from catalog where coalesce((normalized_manifest #>> '{{requested_capabilities,direct_network_egress}}')::boolean, false)),
    'secrets', (select count(*)::integer from catalog where jsonb_array_length(coalesce(normalized_manifest #> '{{requested_capabilities,secret_names}}', '[]'::jsonb)) > 0)
  ) as security_signals
"""


def serialize_catalog_row(row: dict) -> dict:
    manifest = row.get("normalized_manifest") or {}
    classification = manifest.get("classification", {})
    return {
        "skill_id": row["skill_public_id"],
        "slug": row["slug"],
        "display_name": row["display_name"],
        "description": row["description"],
        "category": row["category"],
        "license": row["license"],
        "publisher": {
            "id": row["publisher_external_id"],
            "display_name": row["publisher_name"],
        },
        "latest_version": {
            "artifact_version_id": row["artifact_version_public_id"],
            "version": row["version"],
            "published_artifact_digest": f"sha256:{row['published_artifact_sha256']}",
            "normalized_manifest_digest": f"sha256:{row['normalized_manifest_sha256']}",
            "requested_capabilities_digest": f"sha256:{row['requested_capabilities_sha256']}",
            "runtime_policy": row["runtime_policy"],
            "install_policy": row.get("install_policy") or (
                "install_blocked"
                if row["runtime_policy"] == "artifact_blocked"
                else "install_allowed"
            ),
            "content_mode": row.get("content_mode") or (
                "resources_with_scripts"
                if row["runtime_policy"] in {"script_execution_blocked", "sandboxed_script_allowed"}
                else "resources_read_only"
                if row["runtime_policy"] == "resources_read_only_allowed"
                else "instruction_only"
            ),
            "execution_policy": row.get("execution_policy") or (
                "sandboxed_allowed"
                if row["runtime_policy"] == "sandboxed_script_allowed"
                else "review_required"
                if row["runtime_policy"] == "script_execution_blocked"
                else "blocked"
                if row["runtime_policy"] == "artifact_blocked"
                else "not_applicable"
            ),
            "execution_profile_id": row.get("execution_profile_id"),
            "execution_profile_digest": (
                f"sha256:{row['execution_profile_digest']}"
                if row.get("execution_profile_digest")
                else None
            ),
            "skill_type": classification.get("skill_type", "instruction_only"),
            "file_count": manifest.get("file_summary", {}).get("file_count", 0),
            "artifact_size_bytes": row["artifact_size_bytes"],
            "published_at": row["published_at"],
            "download_count": row["download_count"],
        },
        "source": {
            "type": row["source_type"],
            "url": row.get("source_url"),
            "subpath": row.get("source_subpath"),
            "commit_sha": row.get("source_commit_sha"),
        },
    }


__all__ = ["CATALOG_FACETS_SELECT", "CATALOG_SELECT", "serialize_catalog_row"]
