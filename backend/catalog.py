from __future__ import annotations

import base64
import mimetypes
import re
from functools import lru_cache
from io import BytesIO
from pathlib import Path
from typing import Literal
from zipfile import BadZipFile, ZipFile

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import StreamingResponse

from backend.catalog_common import CATALOG_FACETS_SELECT, CATALOG_SELECT, serialize_catalog_row
from backend.db import connection
from backend.object_store import (
    ObjectStorageError,
    ObjectStoreSettings,
    SkillSquareObjectStore,
    StoredObject,
    object_ref_from_row,
)
from backend.security import load_security_report, public_security_summary


PROJECT_ROOT = Path(__file__).resolve().parents[1]
TEXT_PREVIEW_EXTENSIONS = {
    ".md", ".markdown", ".txt", ".json", ".yaml", ".yml", ".toml",
    ".py", ".js", ".jsx", ".ts", ".tsx", ".sh", ".bash", ".csv", ".xml",
}
MAX_TEXT_PREVIEW_BYTES = 256 * 1024
router = APIRouter()


@lru_cache(maxsize=8)
def _cached_object_store(project_root: str, settings: ObjectStoreSettings) -> SkillSquareObjectStore:
    return SkillSquareObjectStore(Path(project_root), settings)


def _object_store() -> SkillSquareObjectStore:
    return _cached_object_store(str(PROJECT_ROOT.resolve()), ObjectStoreSettings.from_env())


def _digest_label(value: str) -> str:
    return f"sha256:{value}"


def _artifact_filename(slug: str, version: str) -> str:
    safe_version = re.sub(r"[^A-Za-z0-9._-]+", "-", version).strip("-") or "version"
    return f"{slug}-{safe_version}.zip"


def _published_object(row: dict) -> StoredObject:
    return object_ref_from_row(
        row,
        prefix="published",
        legacy_field="published_artifact_path",
        digest_field="published_artifact_sha256",
        size_field="artifact_size_bytes",
    )


def _read_storage_bytes(reference: StoredObject | str, *, expected_sha256: str = "") -> bytes:
    try:
        return _object_store().read_bytes(reference, expected_sha256=expected_sha256)
    except ObjectStorageError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.get("/api/v1/skills/search")
def search_skills(
    q: str | None = Query(default=None, max_length=100),
    category: str | None = Query(default=None, max_length=50),
    license: str | None = Query(default=None, max_length=80),
    skill_type: Literal["instruction_only", "resource_enhanced", "scripted"] | None = None,
    publisher: str | None = Query(default=None, max_length=100),
    runtime_policy: Literal[
        "instruction_only_allowed", "resources_read_only_allowed", "sandboxed_script_allowed",
        "script_execution_blocked", "artifact_blocked"
    ] | None = None,
    source_type: Literal["repository", "zip", "creator"] | None = None,
    has_scripts: bool | None = Query(default=None),
    requires_network: bool | None = Query(default=None),
    requires_secrets: bool | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    sort: Literal["recommended", "newest", "downloads", "name"] = "recommended",
) -> dict:
    clauses = ["true"]
    params: list[object] = []
    if q and q.strip():
        clauses.append("(s.display_name ilike %s or s.description ilike %s or s.slug ilike %s or u.display_name ilike %s)")
        keyword = f"%{q.strip()}%"
        params.extend([keyword, keyword, keyword, keyword])
    if category and category != "全部":
        clauses.append("s.category = %s")
        params.append(category)
    if license:
        clauses.append("s.license = %s")
        params.append(license)
    if skill_type:
        clauses.append("v.normalized_manifest #>> '{classification,skill_type}' = %s")
        params.append(skill_type)
    if publisher:
        clauses.append("(u.external_user_id = %s or u.display_name = %s)")
        params.extend([publisher, publisher])
    if runtime_policy:
        clauses.append("v.runtime_policy = %s")
        params.append(runtime_policy)
    if source_type:
        clauses.append("v.source_type = %s")
        params.append(source_type)
    if has_scripts is not None:
        clauses.append("coalesce((v.normalized_manifest #>> '{classification,contains_scripts}')::boolean, false) = %s")
        params.append(has_scripts)
    if requires_network is not None:
        clauses.append("coalesce((v.normalized_manifest #>> '{requested_capabilities,direct_network_egress}')::boolean, false) = %s")
        params.append(requires_network)
    if requires_secrets is not None:
        clauses.append("(jsonb_array_length(coalesce(v.normalized_manifest #> '{requested_capabilities,secret_names}', '[]'::jsonb)) > 0) = %s")
        params.append(requires_secrets)
    where = " and ".join(clauses)
    order_by = {
        "recommended": """
          (
            ln(v.download_count + 1) * 2
            + greatest(
                0,
                30 - extract(epoch from (now() - v.published_at)) / 86400
              ) / 30
          ) desc,
          v.published_at desc,
          s.id desc
        """,
        "newest": "v.published_at desc, s.id desc",
        "downloads": "v.download_count desc, v.published_at desc",
        "name": "s.display_name asc, s.id asc",
    }[sort]
    order_params: list[object] = []
    if q and q.strip() and sort == "recommended":
        search_term = q.strip()
        order_by = f"""
          case
            when lower(s.slug) = lower(%s) or lower(s.display_name) = lower(%s) then 4
            when s.slug ilike %s or s.display_name ilike %s then 3
            when s.slug ilike %s or s.display_name ilike %s then 2
            when s.description ilike %s then 1
            else 0
          end desc,
          char_length(s.display_name) asc,
          {order_by}
        """
        order_params = [
            search_term, search_term,
            f"{search_term}%", f"{search_term}%",
            f"%{search_term}%", f"%{search_term}%", f"%{search_term}%",
        ]
    with connection() as conn:
        total = conn.execute(
            f"select count(*)::integer as count from ({CATALOG_SELECT} where {where}) catalog",
            params,
        ).fetchone()["count"]
        rows = conn.execute(
            f"{CATALOG_SELECT} where {where} order by {order_by} limit %s offset %s",
            [*params, *order_params, page_size, (page - 1) * page_size],
        ).fetchall()
        facets = dict(conn.execute(CATALOG_FACETS_SELECT).fetchone())
    return {
        "items": [serialize_catalog_row(dict(row)) for row in rows],
        "pagination": {"page": page, "page_size": page_size, "total": total, "pages": (total + page_size - 1) // page_size},
        "sort": sort,
        "filters": {
            "q": q.strip() if q and q.strip() else None,
            "category": category if category and category != "全部" else None,
            "license": license,
            "skill_type": skill_type,
            "publisher": publisher,
            "runtime_policy": runtime_policy,
            "source_type": source_type,
            "has_scripts": has_scripts,
            "requires_network": requires_network,
            "requires_secrets": requires_secrets,
        },
        "facets": facets,
    }


def _load_skill_detail(conn, id_or_slug: str) -> dict | None:
    catalog = conn.execute(
        f"{CATALOG_SELECT} where s.public_id = %s or s.slug = %s",
        (id_or_slug, id_or_slug),
    ).fetchone()
    if not catalog:
        return None
    skill = serialize_catalog_row(dict(catalog))
    versions = conn.execute(
        """
        select public_id, version, published_artifact_sha256, normalized_manifest_sha256,
               requested_capabilities_sha256, artifact_size_bytes, runtime_policy,
               install_policy, content_mode, execution_policy,
               execution_profile_id, execution_profile_digest,
               distribution_status, revocation_status, download_count, published_at
        from skill_square.skill_artifact_versions
        where skill_id = (select id from skill_square.skills where public_id = %s)
        order by published_at desc, id desc
        """,
        (skill["skill_id"],),
    ).fetchall()
    current_version_id = skill["latest_version"]["artifact_version_id"]
    files = conn.execute(
        """
        select f.path, f.size_bytes, f.sha256, f.media_type, f.file_kind,
               f.file_role, f.is_executable
        from skill_square.skill_files f
        join skill_square.skill_artifact_versions v on v.id = f.artifact_version_id
        where v.public_id = %s order by f.path
        """,
        (current_version_id,),
    ).fetchall()
    manifest = dict(catalog)["normalized_manifest"]
    skill["normalized_manifest"] = manifest
    skill["requested_capabilities"] = manifest.get("requested_capabilities", {})
    skill["skill_md_content"] = ""
    entrypoint = str(manifest.get("entrypoint") or "SKILL.md").strip("/")
    if entrypoint and ".." not in Path(entrypoint).parts:
        try:
            artifact_bytes = _object_store().read_bytes(
                _published_object(dict(catalog)),
            )
            with ZipFile(BytesIO(artifact_bytes)) as archive:
                entrypoint_bytes = archive.read(entrypoint)
            if len(entrypoint_bytes) <= MAX_TEXT_PREVIEW_BYTES:
                skill["skill_md_content"] = entrypoint_bytes.decode("utf-8-sig", errors="replace")
        except (BadZipFile, KeyError, ObjectStorageError):
            pass
    skill["files"] = [dict(row) | {"digest": _digest_label(row["sha256"])} for row in files]
    skill["versions"] = [
        {
            "artifact_version_id": row["public_id"],
            "version": row["version"],
            "published_artifact_digest": _digest_label(row["published_artifact_sha256"]),
            "normalized_manifest_digest": _digest_label(row["normalized_manifest_sha256"]),
            "requested_capabilities_digest": _digest_label(row["requested_capabilities_sha256"]),
            "artifact_size_bytes": row["artifact_size_bytes"],
            "runtime_policy": row["runtime_policy"],
            "install_policy": row["install_policy"],
            "content_mode": row["content_mode"],
            "execution_policy": row["execution_policy"],
            "execution_profile_id": row["execution_profile_id"],
            "execution_profile_digest": (
                _digest_label(row["execution_profile_digest"])
                if row["execution_profile_digest"]
                else None
            ),
            "distribution_status": row["distribution_status"],
            "revocation_status": row["revocation_status"],
            "download_count": row["download_count"],
            "published_at": row["published_at"],
        }
        for row in versions
    ]
    return skill


@router.get("/api/v1/skills/{id_or_slug}")
def get_public_skill(id_or_slug: str) -> dict:
    with connection() as conn:
        result = _load_skill_detail(conn, id_or_slug)
    if not result:
        raise HTTPException(status_code=404, detail="Skill 不存在或当前没有可公开版本")
    return result


@router.get("/api/v1/skill-artifact-versions/{artifact_version_id}")
def get_public_artifact_version(artifact_version_id: str) -> dict:
    with connection() as conn:
        row = conn.execute(
            """
            select v.*, s.public_id as skill_public_id, s.slug
            from skill_square.skill_artifact_versions v
            join skill_square.skills s on s.id = v.skill_id
            where v.public_id = %s and v.distribution_status = 'published' and v.revocation_status = 'active'
            """,
            (artifact_version_id,),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Skill 版本不存在或不可下载")
        files = conn.execute(
            """
            select path, size_bytes, sha256, media_type, file_kind, file_role, is_executable
            from skill_square.skill_files
            where artifact_version_id = %s order by path
            """,
            (row["id"],),
        ).fetchall()
        security_report = load_security_report(
            conn,
            submission_id=row["submission_id"],
        )
    return {
        "artifact_version_id": row["public_id"],
        "skill_id": row["skill_public_id"],
        "slug": row["slug"],
        "version": row["version"],
        "source_artifact_digest": _digest_label(row["source_artifact_sha256"]),
        "published_artifact_digest": _digest_label(row["published_artifact_sha256"]),
        "normalized_manifest_digest": _digest_label(row["normalized_manifest_sha256"]),
        "requested_capabilities_digest": _digest_label(row["requested_capabilities_sha256"]),
        "artifact_size_bytes": row["artifact_size_bytes"],
        "runtime_policy": row["runtime_policy"],
        "install_policy": row["install_policy"],
        "content_mode": row["content_mode"],
        "execution_policy": row["execution_policy"],
        "execution_profile_id": row["execution_profile_id"],
        "execution_profile_digest": (
            _digest_label(row["execution_profile_digest"])
            if row["execution_profile_digest"]
            else None
        ),
        "normalized_manifest": row["normalized_manifest"],
        "files": [dict(item) | {"digest": _digest_label(item["sha256"])} for item in files],
        "published_at": row["published_at"],
        "security": public_security_summary(security_report),
    }


@router.get("/api/v1/skill-artifact-versions/{artifact_version_id}/security-summary")
def get_public_artifact_security_summary(artifact_version_id: str) -> dict:
    with connection() as conn:
        row = conn.execute(
            """
            select v.submission_id, v.distribution_status, v.revocation_status,
                   v.revoked_at, v.published_artifact_sha256
            from skill_square.skill_artifact_versions v
            where v.public_id = %s
            """,
            (artifact_version_id,),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Skill 版本不存在")
        report = load_security_report(
            conn,
            submission_id=row["submission_id"],
        )
    return {
        "artifact_version_id": artifact_version_id,
        "artifact_digest": _digest_label(row["published_artifact_sha256"]),
        "distribution_status": row["distribution_status"],
        "revocation_status": row["revocation_status"],
        "revoked_at": row["revoked_at"],
        "runtime_load_allowed": (
            row["distribution_status"] == "published"
            and row["revocation_status"] == "active"
            and bool(
                report
                and report["status"] == "completed"
                and report["verdict"] in {"passed", "review_required"}
            )
        ),
        **public_security_summary(report),
    }


@router.get("/api/v1/skill-artifact-versions/{artifact_version_id}/files/{file_path:path}")
def preview_public_artifact_file(artifact_version_id: str, file_path: str) -> dict:
    normalized_path = file_path.strip("/")
    if not normalized_path or ".." in Path(normalized_path).parts:
        raise HTTPException(status_code=400, detail="文件路径无效")
    with connection() as conn:
        row = conn.execute(
            """
            select v.published_artifact_path, v.published_storage_provider, v.published_bucket,
                   v.published_object_key, v.published_version_id, v.published_artifact_sha256,
                   v.artifact_size_bytes,
                   f.path, f.size_bytes, f.media_type, f.file_kind, f.file_role, f.sha256
            from skill_square.skill_artifact_versions v
            join skill_square.skill_files f on f.artifact_version_id = v.id
            where v.public_id = %s
              and v.distribution_status = 'published'
              and v.revocation_status = 'active'
              and f.path = %s
            """,
            (artifact_version_id, normalized_path),
        ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="文件不存在或当前版本不可公开访问")
    extension = Path(normalized_path).suffix.lower()
    media_type = row["media_type"] or mimetypes.guess_type(normalized_path)[0] or "application/octet-stream"
    if not (media_type.startswith("text/") or extension in TEXT_PREVIEW_EXTENSIONS):
        raise HTTPException(status_code=415, detail="当前文件类型不支持在线预览")
    if row["size_bytes"] > MAX_TEXT_PREVIEW_BYTES:
        raise HTTPException(status_code=413, detail="文件超过 256 KB，请下载制品后查看")
    try:
        artifact_bytes = _read_storage_bytes(
            _published_object(dict(row)),
        )
        with ZipFile(BytesIO(artifact_bytes)) as archive:
            content = archive.read(normalized_path)
    except KeyError as error:
        raise HTTPException(status_code=503, detail="制品文件索引与 ZIP 内容不一致") from error
    except BadZipFile as error:
        raise HTTPException(status_code=503, detail="制品 ZIP 无法读取") from error
    if len(content) > MAX_TEXT_PREVIEW_BYTES:
        raise HTTPException(status_code=413, detail="文件超过 256 KB，请下载制品后查看")
    return {
        "path": normalized_path,
        "media_type": media_type,
        "file_kind": row["file_kind"],
        "file_role": dict(row).get("file_role") or (
            "instruction" if row["file_kind"] == "skill" else "reference"
        ),
        "size_bytes": len(content),
        "digest": _digest_label(row["sha256"]),
        "content": content.decode("utf-8-sig", errors="replace"),
    }


@router.get("/api/v1/skill-artifact-versions/{artifact_version_id}/download")
def download_public_artifact(artifact_version_id: str) -> StreamingResponse:
    with connection() as conn:
        row = conn.execute(
            """
            select v.*, s.slug
            from skill_square.skill_artifact_versions v join skill_square.skills s on s.id = v.skill_id
            where v.public_id = %s and v.distribution_status = 'published' and v.revocation_status = 'active'
            """,
            (artifact_version_id,),
        ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Skill 版本不存在或不可下载")
    content = _read_storage_bytes(
        _published_object(dict(row)),
    )
    with connection() as conn:
        conn.execute(
            """
            update skill_square.skill_artifact_versions
            set download_count = download_count + 1
            where id = %s and distribution_status = 'published' and revocation_status = 'active'
            """,
            (row["id"],),
        )
        conn.commit()
    digest_bytes = bytes.fromhex(row["published_artifact_sha256"])
    return StreamingResponse(
        BytesIO(content),
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="{_artifact_filename(row["slug"], row["version"])}"',
            "Content-Length": str(len(content)),
            "Content-Digest": f"sha-256=:{base64.b64encode(digest_bytes).decode('ascii')}:",
            "ETag": f'"sha256-{row["published_artifact_sha256"]}"',
            "Cache-Control": "public, max-age=31536000, immutable",
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get("/api/skills")
def list_skills_legacy(q: str | None = None, category: str | None = None) -> list[dict]:
    result = search_skills(
        q=q, category=category, license=None, skill_type=None, publisher=None,
        runtime_policy=None, source_type=None, has_scripts=None,
        requires_network=None, requires_secrets=None,
        page=1, page_size=100, sort="recommended",
    )
    return [
        {
            "id": item["slug"], "title": item["display_name"], "description": item["description"],
            "owner": item["publisher"]["display_name"], "repo": item["source"]["url"] or "uploaded ZIP",
            "license": item["license"], "updated": item["latest_version"]["published_at"],
            "downloads": item["latest_version"]["download_count"], "version": f'v{item["latest_version"]["version"]}',
            "category": item["category"], "accent": "violet", "icon": "PackageCheck",
            "artifact_version_id": item["latest_version"]["artifact_version_id"],
        }
        for item in result["items"]
    ]
