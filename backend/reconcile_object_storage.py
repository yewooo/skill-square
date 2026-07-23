from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from dotenv import load_dotenv


PROJECT_ROOT = Path(__file__).resolve().parents[1]
load_dotenv(PROJECT_ROOT / ".env")

from backend.db import close_pool, connection, open_pool
from backend.object_store import ObjectStorageError, SkillSquareObjectStore, StoredObject


def _reference(row: dict[str, Any]) -> StoredObject:
    return StoredObject(
        provider=str(row["provider"]),
        bucket=str(row["bucket"]),
        object_key=str(row["object_key"]),
        version_id=str(row["version_id"]),
        sha256=str(row["sha256"]),
        size_bytes=int(row["size_bytes"]),
    )


def reconcile(*, apply: bool = False, limit: int = 500) -> dict[str, Any]:
    store = SkillSquareObjectStore(PROJECT_ROOT)
    store.ensure_ready()
    result: dict[str, Any] = {
        "apply": apply,
        "checked": 0,
        "healthy": 0,
        "missing_or_mismatched": [],
        "unbound_verified": [],
        "untracked_versions": [],
        "delete_jobs_completed": 0,
        "delete_jobs_failed": [],
    }
    open_pool()
    try:
        with connection() as conn:
            objects = conn.execute(
                """
                select o.*, count(b.id)::integer as binding_count
                from skill_square.storage_objects o
                left join skill_square.storage_object_bindings b on b.storage_object_id = o.id
                where o.state in ('verified', 'ready', 'failed', 'orphaned')
                group by o.id
                order by o.updated_at, o.id
                limit %s
                """,
                (limit,),
            ).fetchall()

        for raw in objects:
            row = dict(raw)
            reference = _reference(row)
            result["checked"] += 1
            try:
                inspected = store.stat(reference)
                if inspected.version_id != reference.version_id:
                    raise ObjectStorageError("对象 Version ID 与数据库不一致")
                if inspected.size_bytes is not None and inspected.size_bytes != reference.size_bytes:
                    raise ObjectStorageError("对象大小与数据库不一致")
                result["healthy"] += 1
                if apply:
                    with connection() as conn:
                        conn.execute(
                            """
                            update skill_square.storage_objects
                            set last_verified_at = now(), last_error = null,
                                state = case when state = 'failed' then 'ready' else state end,
                                updated_at = now()
                            where id = %s
                            """,
                            (row["id"],),
                        )
                        conn.commit()
            except ObjectStorageError as exc:
                result["missing_or_mismatched"].append(
                    {"storage_object_id": row["id"], "message": str(exc)}
                )
                if apply:
                    with connection() as conn:
                        with conn.transaction():
                            conn.execute(
                                """
                                update skill_square.storage_objects
                                set state = 'failed', retry_count = retry_count + 1,
                                    last_error = %s, updated_at = now()
                                where id = %s
                                """,
                                (str(exc)[:1000], row["id"]),
                            )
                            conn.execute(
                                """
                                insert into skill_square.storage_object_jobs (
                                  storage_object_id, operation, status, last_error, next_attempt_at
                                ) values (%s, 'verify', 'pending', %s, now() + interval '5 minutes')
                                on conflict (storage_object_id, operation)
                                  where status in ('pending', 'running')
                                do update set status = 'pending', last_error = excluded.last_error,
                                              next_attempt_at = excluded.next_attempt_at, updated_at = now()
                                """,
                                (row["id"], str(exc)[:1000]),
                            )

            if row["state"] == "verified" and row["binding_count"] == 0:
                result["unbound_verified"].append(row["id"])
                if apply:
                    with connection() as conn:
                        with conn.transaction():
                            conn.execute(
                                """
                                update skill_square.storage_objects
                                set state = 'orphaned', last_error = '对象没有业务绑定', updated_at = now()
                                where id = %s and state = 'verified'
                                """,
                                (row["id"],),
                            )
                            if row["object_kind"] == "submission":
                                conn.execute(
                                    """
                                    insert into skill_square.storage_object_jobs (
                                      storage_object_id, operation, status, next_attempt_at
                                    ) values (%s, 'delete', 'pending', now() + interval '1 hour')
                                    on conflict (storage_object_id, operation)
                                      where status in ('pending', 'running')
                                    do nothing
                                    """,
                                    (row["id"],),
                                )

        with connection() as conn:
            known_versions = {
                (item["bucket"], item["object_key"], item["version_id"])
                for item in conn.execute(
                    """
                    select bucket, object_key, version_id
                    from skill_square.storage_objects
                    where provider = 's3'
                    """
                ).fetchall()
            }
        client = store._client()
        for bucket, object_kind in (
            (store.settings.submissions_bucket, "submission"),
            (store.settings.artifacts_bucket, "published_artifact"),
        ):
            paginator = client.get_paginator("list_object_versions")
            for page in paginator.paginate(Bucket=bucket):
                for version in page.get("Versions", []):
                    identity = (bucket, str(version["Key"]), str(version["VersionId"]))
                    if identity[1].startswith("_health/"):
                        continue
                    if identity in known_versions:
                        continue
                    head = client.head_object(Bucket=bucket, Key=identity[1], VersionId=identity[2])
                    digest = str((head.get("Metadata") or {}).get("sha256") or "")
                    finding = {
                        "bucket": bucket,
                        "object_key": identity[1],
                        "version_id": identity[2],
                        "sha256": digest,
                        "size_bytes": int(head.get("ContentLength") or 0),
                        "is_latest": bool(version.get("IsLatest")),
                    }
                    result["untracked_versions"].append(finding)
                    if apply and len(digest) == 64:
                        with connection() as conn:
                            with conn.transaction():
                                registered = conn.execute(
                                    """
                                    insert into skill_square.storage_objects (
                                      object_kind, provider, bucket, object_key, version_id,
                                      sha256, size_bytes, state, last_error
                                    ) values (%s, 's3', %s, %s, %s, %s, %s, 'orphaned',
                                              '在 MinIO 发现未登记对象版本')
                                    on conflict (provider, bucket, object_key, version_id)
                                      do update set updated_at = now()
                                    returning id
                                    """,
                                    (object_kind, bucket, identity[1], identity[2], digest, finding["size_bytes"]),
                                ).fetchone()
                                if object_kind == "submission" and finding["is_latest"]:
                                    conn.execute(
                                        """
                                        insert into skill_square.storage_object_jobs (
                                          storage_object_id, operation, status, next_attempt_at
                                        ) values (%s, 'delete', 'pending', now() + interval '1 hour')
                                        on conflict (storage_object_id, operation)
                                          where status in ('pending', 'running')
                                        do nothing
                                        """,
                                        (registered["id"],),
                                    )

        if apply:
            with connection() as conn:
                jobs = conn.execute(
                    """
                    select j.id as job_id, o.*
                    from skill_square.storage_object_jobs j
                    join skill_square.storage_objects o on o.id = j.storage_object_id
                    where j.operation = 'delete' and j.status = 'pending'
                      and j.next_attempt_at <= now()
                    order by j.next_attempt_at, j.id
                    limit %s
                    """,
                    (limit,),
                ).fetchall()
            for raw in jobs:
                row = dict(raw)
                try:
                    if row["object_kind"] == "published_artifact":
                        raise ObjectStorageError("正式制品只能由受控保留策略清理")
                    store.delete(_reference(row))
                    with connection() as conn:
                        with conn.transaction():
                            conn.execute(
                                """
                                update skill_square.storage_objects
                                set state = 'deleted', deleted_at = now(), last_error = null,
                                    updated_at = now()
                                where id = %s
                                """,
                                (row["id"],),
                            )
                            conn.execute(
                                """
                                update skill_square.storage_object_jobs
                                set status = 'completed', attempts = attempts + 1, updated_at = now()
                                where id = %s
                                """,
                                (row["job_id"],),
                            )
                    result["delete_jobs_completed"] += 1
                except ObjectStorageError as exc:
                    result["delete_jobs_failed"].append(
                        {"storage_object_id": row["id"], "message": str(exc)}
                    )
                    with connection() as conn:
                        with conn.transaction():
                            conn.execute(
                                """
                                update skill_square.storage_objects
                                set state = 'failed', retry_count = retry_count + 1,
                                    last_error = %s, updated_at = now()
                                where id = %s
                                """,
                                (str(exc)[:1000], row["id"]),
                            )
                            conn.execute(
                                """
                                update skill_square.storage_object_jobs
                                set status = 'pending', attempts = attempts + 1, last_error = %s,
                                    next_attempt_at = now() + interval '15 minutes', updated_at = now()
                                where id = %s
                                """,
                                (str(exc)[:1000], row["job_id"]),
                            )
    finally:
        close_pool()
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="Reconcile Skill Square database and object storage")
    parser.add_argument("--apply", action="store_true", help="persist state changes and run due delete jobs")
    parser.add_argument("--limit", type=int, default=500)
    parser.add_argument(
        "--summary",
        action="store_true",
        help="print counts and a small error sample instead of every object finding",
    )
    args = parser.parse_args()
    if not 1 <= args.limit <= 10_000:
        parser.error("--limit must be between 1 and 10000")
    result = reconcile(apply=args.apply, limit=args.limit)
    if args.summary:
        output = {
            "apply": result["apply"],
            "checked": result["checked"],
            "healthy": result["healthy"],
            "missing_or_mismatched_count": len(result["missing_or_mismatched"]),
            "unbound_verified_count": len(result["unbound_verified"]),
            "untracked_versions_count": len(result["untracked_versions"]),
            "delete_jobs_completed": result["delete_jobs_completed"],
            "delete_jobs_failed_count": len(result["delete_jobs_failed"]),
            "samples": {
                "missing_or_mismatched": result["missing_or_mismatched"][:3],
                "untracked_versions": result["untracked_versions"][:3],
                "delete_jobs_failed": result["delete_jobs_failed"][:3],
            },
        }
    else:
        output = result
    print(json.dumps(output, ensure_ascii=False, indent=2))
    return 1 if (
        result["missing_or_mismatched"]
        or result["delete_jobs_failed"]
        or result["untracked_versions"]
    ) else 0


if __name__ == "__main__":
    raise SystemExit(main())
