from __future__ import annotations

import json
import secrets
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from psycopg.errors import UniqueViolation
from pydantic import BaseModel, Field

from backend.auth import Identity
from backend.catalog_common import serialize_catalog_row
from backend.db import connection
from backend.dependencies import require_admin


router = APIRouter()


class CollectionItemInput(BaseModel):
    skill_id: str = Field(min_length=1, max_length=64)
    note: str = Field(default="", max_length=500)


class AdminCollectionCreate(BaseModel):
    slug: str = Field(pattern=r"^[a-z0-9]+(?:-[a-z0-9]+)*$", min_length=1, max_length=80)
    title: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=1000)
    theme: Literal["violet", "cyan", "orange", "green"] = "violet"
    icon: Literal["workflow", "blocks", "route", "shield", "sparkles"] = "workflow"
    sort_order: int = Field(default=0, ge=0, le=10_000)
    skills: list[CollectionItemInput] = Field(default_factory=list, max_length=30)


class AdminCollectionUpdate(BaseModel):
    revision: int = Field(ge=1)
    slug: str | None = Field(default=None, pattern=r"^[a-z0-9]+(?:-[a-z0-9]+)*$", min_length=1, max_length=80)
    title: str | None = Field(default=None, min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=1000)
    theme: Literal["violet", "cyan", "orange", "green"] | None = None
    icon: Literal["workflow", "blocks", "route", "shield", "sparkles"] | None = None
    sort_order: int | None = Field(default=None, ge=0, le=10_000)
    skills: list[CollectionItemInput] | None = Field(default=None, max_length=30)


class AdminCollectionStatusUpdate(BaseModel):
    revision: int = Field(ge=1)
    status: Literal["draft", "published", "archived"]


COLLECTION_ITEM_SELECT = """
select
  ci.collection_id, ci.position, ci.note,
  s.public_id as skill_public_id, s.slug, s.display_name, s.description, s.category, s.license,
  u.external_user_id as publisher_external_id, u.display_name as publisher_name,
  v.public_id as artifact_version_public_id, v.version, v.source_type, v.source_url, v.source_subpath,
  v.source_commit_sha, v.published_artifact_sha256, v.normalized_manifest_sha256,
  v.requested_capabilities_sha256, v.artifact_size_bytes, v.normalized_manifest,
  v.runtime_policy, v.install_policy, v.content_mode, v.execution_policy,
  v.execution_profile_id, v.execution_profile_digest,
  v.distribution_status, v.revocation_status, v.download_count, v.published_at
from skill_square.collection_items ci
join skill_square.skills s on s.id = ci.skill_id
join skill_square.app_users u on u.id = s.publisher_id
join lateral (
  select av.* from skill_square.skill_artifact_versions av
  where av.skill_id = s.id and av.distribution_status = 'published' and av.revocation_status = 'active'
  order by av.published_at desc, av.id desc limit 1
) v on true
"""


def _collection_public_id() -> str:
    value = secrets.token_urlsafe(12).replace("-", "").replace("_", "")[:16]
    return f"col_{value}"


def collection_skills(conn, collection_ids: list[int]) -> dict[int, list[dict]]:
    grouped = {collection_id: [] for collection_id in collection_ids}
    if not collection_ids:
        return grouped
    rows = conn.execute(
        f"{COLLECTION_ITEM_SELECT} where ci.collection_id = any(%s) order by ci.collection_id, ci.position",
        (collection_ids,),
    ).fetchall()
    for row in rows:
        serialized = serialize_catalog_row(dict(row))
        serialized["position"] = row["position"]
        serialized["collection_note"] = row["note"]
        grouped[row["collection_id"]].append(serialized)
    return grouped


def serialize_collection(row: dict, skills: list[dict], *, preview: bool) -> dict:
    visible_skills = skills[:4] if preview else skills
    return {
        "collection_id": row["public_id"],
        "slug": row["slug"],
        "title": row["title"],
        "description": row["description"],
        "theme": row["theme"],
        "icon": row["icon"],
        "skill_count": len(skills),
        "total_downloads": sum(skill["latest_version"]["download_count"] for skill in skills),
        "curator": {
            "display_name": row["curator_name"],
            "external_id": row["curator_external_id"],
        },
        "skills": visible_skills,
        "published_at": row["published_at"],
        "updated_at": row["updated_at"],
    }


def admin_collection_detail(conn, id_or_slug: str) -> dict | None:
    row = conn.execute(
        """
        select c.*, u.display_name as curator_name, u.external_user_id as curator_external_id
        from skill_square.collections c
        join skill_square.app_users u on u.id = c.curator_id
        where c.public_id = %s or c.slug = %s
        """,
        (id_or_slug, id_or_slug),
    ).fetchone()
    if not row:
        return None
    skills = collection_skills(conn, [row["id"]])[row["id"]]
    events = conn.execute(
        """
        select e.event_type, e.from_status, e.to_status, e.metadata, e.created_at,
               coalesce(u.display_name, '系统') as actor_name
        from skill_square.collection_events e
        left join skill_square.app_users u on u.id = e.actor_id
        where e.collection_id = %s
        order by e.created_at desc, e.id desc
        """,
        (row["id"],),
    ).fetchall()
    payload = serialize_collection(dict(row), skills, preview=False)
    payload.update(
        {
            "status": row["status"],
            "sort_order": row["sort_order"],
            "revision": row["revision"],
            "created_at": row["created_at"],
            "events": [dict(item) for item in events],
        }
    )
    return payload


def replace_collection_items(conn, collection_id: int, items: list[CollectionItemInput]) -> None:
    skill_ids = [item.skill_id for item in items]
    if len(skill_ids) != len(set(skill_ids)):
        raise HTTPException(status_code=422, detail="同一个 Skill 不能在合集内重复出现")
    rows = []
    if skill_ids:
        rows = conn.execute(
            """
            select s.id, s.public_id
            from skill_square.skills s
            where s.public_id = any(%s)
              and exists (
                select 1 from skill_square.skill_artifact_versions v
                where v.skill_id = s.id
                  and v.distribution_status = 'published'
                  and v.revocation_status = 'active'
              )
            """,
            (skill_ids,),
        ).fetchall()
        found = {row["public_id"] for row in rows}
        missing = [skill_id for skill_id in skill_ids if skill_id not in found]
        if missing:
            raise HTTPException(status_code=422, detail=f"Skill 不存在或没有有效公开版本：{', '.join(missing)}")
    db_ids = {row["public_id"]: row["id"] for row in rows}
    conn.execute("delete from skill_square.collection_items where collection_id = %s", (collection_id,))
    for position, item in enumerate(items, start=1):
        conn.execute(
            """
            insert into skill_square.collection_items (collection_id, skill_id, position, note)
            values (%s, %s, %s, %s)
            """,
            (collection_id, db_ids[item.skill_id], position, item.note.strip()),
        )


def record_collection_event(
    conn,
    collection_id: int,
    actor_id: int,
    event_type: str,
    *,
    from_status: str | None = None,
    to_status: str | None = None,
    metadata: dict | None = None,
) -> None:
    conn.execute(
        """
        insert into skill_square.collection_events
          (collection_id, actor_id, event_type, from_status, to_status, metadata)
        values (%s, %s, %s, %s, %s, %s::jsonb)
        """,
        (collection_id, actor_id, event_type, from_status, to_status, json.dumps(metadata or {}, ensure_ascii=False)),
    )


@router.get("/api/v1/collections")
def list_public_collections() -> dict:
    with connection() as conn:
        rows = conn.execute(
            """
            select c.*, u.display_name as curator_name, u.external_user_id as curator_external_id
            from skill_square.collections c
            join skill_square.app_users u on u.id = c.curator_id
            where c.status = 'published'
            order by c.sort_order, c.published_at desc, c.id
            """
        ).fetchall()
        grouped = collection_skills(conn, [row["id"] for row in rows])
    items = [serialize_collection(dict(row), grouped[row["id"]], preview=True) for row in rows]
    return {"items": items, "total": len(items)}


@router.get("/api/v1/collections/{id_or_slug}")
def get_public_collection(id_or_slug: str) -> dict:
    with connection() as conn:
        row = conn.execute(
            """
            select c.*, u.display_name as curator_name, u.external_user_id as curator_external_id
            from skill_square.collections c
            join skill_square.app_users u on u.id = c.curator_id
            where c.status = 'published' and (c.public_id = %s or c.slug = %s)
            """,
            (id_or_slug, id_or_slug),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="合集不存在或尚未发布")
        skills = collection_skills(conn, [row["id"]])[row["id"]]
    return serialize_collection(dict(row), skills, preview=False)


@router.get("/api/admin/collections")
def list_admin_collections(
    _: Annotated[Identity, Depends(require_admin)],
    status: Literal["draft", "published", "archived"] | None = Query(default=None),
) -> dict:
    params: list[object] = []
    clause = ""
    if status:
        clause = "where c.status = %s"
        params.append(status)
    with connection() as conn:
        rows = conn.execute(
            f"""
            select c.*, u.display_name as curator_name, u.external_user_id as curator_external_id
            from skill_square.collections c
            join skill_square.app_users u on u.id = c.curator_id
            {clause}
            order by c.sort_order, c.updated_at desc, c.id
            """,
            params,
        ).fetchall()
        grouped = collection_skills(conn, [row["id"] for row in rows])
    items = []
    for row in rows:
        payload = serialize_collection(dict(row), grouped[row["id"]], preview=False)
        payload.update({"status": row["status"], "sort_order": row["sort_order"], "revision": row["revision"]})
        items.append(payload)
    return {"items": items, "total": len(items)}


@router.get("/api/admin/collections/{id_or_slug}")
def get_admin_collection(
    id_or_slug: str,
    _: Annotated[Identity, Depends(require_admin)],
) -> dict:
    with connection() as conn:
        result = admin_collection_detail(conn, id_or_slug)
    if not result:
        raise HTTPException(status_code=404, detail="合集不存在")
    return result


@router.post("/api/admin/collections", status_code=201)
def create_admin_collection(
    payload: AdminCollectionCreate,
    admin: Annotated[Identity, Depends(require_admin)],
) -> dict:
    try:
        with connection() as conn:
            with conn.transaction():
                row = conn.execute(
                    """
                    insert into skill_square.collections
                      (public_id, slug, title, description, curator_id, status, theme, icon, sort_order)
                    values (%s, %s, %s, %s, %s, 'draft', %s, %s, %s)
                    returning *
                    """,
                    (
                        _collection_public_id(),
                        payload.slug,
                        payload.title.strip(),
                        payload.description.strip(),
                        admin.id,
                        payload.theme,
                        payload.icon,
                        payload.sort_order,
                    ),
                ).fetchone()
                replace_collection_items(conn, row["id"], payload.skills)
                record_collection_event(conn, row["id"], admin.id, "created", to_status="draft")
                result = admin_collection_detail(conn, row["public_id"])
    except UniqueViolation as error:
        raise HTTPException(status_code=409, detail="合集 slug 已存在") from error
    return result


@router.patch("/api/admin/collections/{id_or_slug}")
def update_admin_collection(
    id_or_slug: str,
    payload: AdminCollectionUpdate,
    admin: Annotated[Identity, Depends(require_admin)],
) -> dict:
    values = payload.model_dump(exclude_unset=True)
    items = values.pop("skills", None)
    revision = values.pop("revision")
    try:
        with connection() as conn:
            with conn.transaction():
                current = conn.execute(
                    "select * from skill_square.collections where public_id = %s or slug = %s for update",
                    (id_or_slug, id_or_slug),
                ).fetchone()
                if not current:
                    raise HTTPException(status_code=404, detail="合集不存在")
                if current["revision"] != revision:
                    raise HTTPException(status_code=409, detail="合集已被其他管理员修改，请刷新后重试")
                assignments = []
                params: list[object] = []
                for field in ("slug", "title", "description", "theme", "icon", "sort_order"):
                    if field in values:
                        assignments.append(f"{field} = %s")
                        value = values[field]
                        params.append(value.strip() if isinstance(value, str) else value)
                assignments.append("revision = revision + 1")
                params.append(current["id"])
                conn.execute(
                    f"update skill_square.collections set {', '.join(assignments)} where id = %s",
                    params,
                )
                if items is not None:
                    replace_collection_items(
                        conn,
                        current["id"],
                        [CollectionItemInput(**item) for item in items],
                    )
                record_collection_event(
                    conn,
                    current["id"],
                    admin.id,
                    "items_reordered" if items is not None and not values else "updated",
                    metadata={
                        "fields": sorted(values),
                        "skill_count": len(items) if items is not None else None,
                    },
                )
                result = admin_collection_detail(conn, current["public_id"])
    except UniqueViolation as error:
        raise HTTPException(status_code=409, detail="合集 slug 已存在") from error
    return result


@router.post("/api/admin/collections/{id_or_slug}/status")
def update_admin_collection_status(
    id_or_slug: str,
    payload: AdminCollectionStatusUpdate,
    admin: Annotated[Identity, Depends(require_admin)],
) -> dict:
    with connection() as conn:
        with conn.transaction():
            current = conn.execute(
                "select * from skill_square.collections where public_id = %s or slug = %s for update",
                (id_or_slug, id_or_slug),
            ).fetchone()
            if not current:
                raise HTTPException(status_code=404, detail="合集不存在")
            if current["revision"] != payload.revision:
                raise HTTPException(status_code=409, detail="合集已被其他管理员修改，请刷新后重试")
            if payload.status == "published":
                item_count = conn.execute(
                    "select count(*)::integer as count from skill_square.collection_items where collection_id = %s",
                    (current["id"],),
                ).fetchone()["count"]
                if item_count == 0:
                    raise HTTPException(status_code=422, detail="至少添加一个 Skill 后才能发布合集")
            published_at = "coalesce(published_at, now())" if payload.status == "published" else "published_at"
            conn.execute(
                f"update skill_square.collections set status = %s, published_at = {published_at}, revision = revision + 1 where id = %s",
                (payload.status, current["id"]),
            )
            event_type = (
                "published"
                if payload.status == "published"
                else "archived"
                if payload.status == "archived"
                else "restored"
            )
            record_collection_event(
                conn,
                current["id"],
                admin.id,
                event_type,
                from_status=current["status"],
                to_status=payload.status,
            )
            result = admin_collection_detail(conn, current["public_id"])
    return result


@router.delete("/api/admin/collections/{id_or_slug}")
def delete_admin_collection(
    id_or_slug: str,
    _: Annotated[Identity, Depends(require_admin)],
) -> dict:
    with connection() as conn:
        with conn.transaction():
            current = conn.execute(
                "select * from skill_square.collections where public_id = %s or slug = %s for update",
                (id_or_slug, id_or_slug),
            ).fetchone()
            if not current:
                raise HTTPException(status_code=404, detail="合集不存在")
            if current["status"] == "published":
                raise HTTPException(status_code=409, detail="已发布合集必须先归档，不能直接删除")
            conn.execute(
                "delete from skill_square.collections where id = %s",
                (current["id"],),
            )
    return {"deleted": current["public_id"]}


__all__ = [
    "COLLECTION_ITEM_SELECT",
    "CollectionItemInput",
    "router",
    "replace_collection_items",
    "serialize_collection",
]
