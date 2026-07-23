from __future__ import annotations

from typing import Literal

from backend.db import connection
from backend.object_store import StoredObject


ObjectKind = Literal["submission", "published_artifact", "user_file", "runtime_artifact"]
OwnerType = Literal["submission", "artifact_version"]


def register_verified_object(location: StoredObject, *, object_kind: ObjectKind) -> int:
    if not location.sha256 or location.size_bytes is None:
        raise ValueError("登记对象必须包含 SHA-256 和大小")
    with connection() as conn:
        with conn.transaction():
            row = conn.execute(
                """
                insert into skill_square.storage_objects (
                  object_kind, provider, bucket, object_key, version_id, sha256, size_bytes,
                  state, last_verified_at
                ) values (%s, %s, %s, %s, %s, %s, %s, 'verified', now())
                on conflict (provider, bucket, object_key, version_id) do update
                set sha256 = excluded.sha256,
                    size_bytes = excluded.size_bytes,
                    object_kind = excluded.object_kind,
                    state = case
                      when skill_square.storage_objects.state in ('ready', 'deleted')
                        then skill_square.storage_objects.state
                      else 'verified'
                    end,
                    last_error = null,
                    last_verified_at = now(),
                    updated_at = now()
                returning id
                """,
                (
                    object_kind,
                    location.provider,
                    location.bucket,
                    location.object_key,
                    location.version_id,
                    location.sha256,
                    location.size_bytes,
                ),
            ).fetchone()
    return int(row["id"])


def bind_ready_object(
    conn,
    location: StoredObject,
    *,
    owner_type: OwnerType,
    owner_id: int,
    owner_public_id: str,
) -> None:
    row = conn.execute(
        """
        update skill_square.storage_objects
        set state = 'ready', last_error = null, last_verified_at = now(), updated_at = now()
        where provider = %s and bucket = %s and object_key = %s and version_id = %s
        returning id
        """,
        (location.provider, location.bucket, location.object_key, location.version_id),
    ).fetchone()
    if not row:
        raise RuntimeError("对象尚未登记，不能绑定业务记录")
    conn.execute(
        """
        insert into skill_square.storage_object_bindings (
          storage_object_id, owner_type, owner_id, owner_public_id
        ) values (%s, %s, %s, %s)
        on conflict (storage_object_id, owner_type, owner_id) do nothing
        """,
        (row["id"], owner_type, owner_id, owner_public_id),
    )


def mark_unbound_object_orphaned(location: StoredObject, error: str) -> bool:
    """Keep failed publication uploads visible to reconciliation without touching bound artifacts."""
    message = error.strip()[:1000] or "发布事务失败，对象未绑定"
    with connection() as conn:
        with conn.transaction():
            row = conn.execute(
                """
                update skill_square.storage_objects o
                set state = 'orphaned', last_error = %s, updated_at = now()
                where o.provider = %s and o.bucket = %s
                  and o.object_key = %s and o.version_id = %s
                  and not exists (
                    select 1 from skill_square.storage_object_bindings b
                    where b.storage_object_id = o.id
                  )
                returning o.id
                """,
                (
                    message,
                    location.provider,
                    location.bucket,
                    location.object_key,
                    location.version_id,
                ),
            ).fetchone()
    return row is not None


def mark_object_deleting(location: StoredObject) -> int | None:
    with connection() as conn:
        with conn.transaction():
            row = conn.execute(
                """
                update skill_square.storage_objects
                set state = 'deleting', last_error = null, updated_at = now()
                where provider = %s and bucket = %s and object_key = %s and version_id = %s
                  and state <> 'deleted'
                returning id
                """,
                (location.provider, location.bucket, location.object_key, location.version_id),
            ).fetchone()
            if not row:
                return None
            conn.execute(
                """
                insert into skill_square.storage_object_jobs (storage_object_id, operation, status)
                values (%s, 'delete', 'running')
                on conflict (storage_object_id, operation)
                  where status in ('pending', 'running')
                do update set status = 'running', attempts = skill_square.storage_object_jobs.attempts + 1,
                              updated_at = now()
                """,
                (row["id"],),
            )
    return int(row["id"])


def mark_object_deleted(storage_object_id: int | None) -> None:
    if storage_object_id is None:
        return
    with connection() as conn:
        with conn.transaction():
            conn.execute(
                """
                update skill_square.storage_objects
                set state = 'deleted', deleted_at = now(), last_error = null, updated_at = now()
                where id = %s
                """,
                (storage_object_id,),
            )
            conn.execute(
                """
                update skill_square.storage_object_jobs
                set status = 'completed', updated_at = now()
                where storage_object_id = %s and operation = 'delete' and status in ('pending', 'running')
                """,
                (storage_object_id,),
            )


def mark_object_delete_failed(storage_object_id: int | None, error: str) -> None:
    if storage_object_id is None:
        return
    message = error[:1000]
    with connection() as conn:
        with conn.transaction():
            conn.execute(
                """
                update skill_square.storage_objects
                set state = 'failed', retry_count = retry_count + 1,
                    last_error = %s, updated_at = now()
                where id = %s
                """,
                (message, storage_object_id),
            )
            conn.execute(
                """
                update skill_square.storage_object_jobs
                set status = 'pending', last_error = %s,
                    next_attempt_at = now() + interval '5 minutes', updated_at = now()
                where storage_object_id = %s and operation = 'delete' and status in ('pending', 'running')
                """,
                (message, storage_object_id),
            )


__all__ = [
    "bind_ready_object",
    "mark_object_deleted",
    "mark_object_delete_failed",
    "mark_object_deleting",
    "mark_unbound_object_orphaned",
    "register_verified_object",
]
