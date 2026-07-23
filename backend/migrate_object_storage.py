from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

from dotenv import load_dotenv


PROJECT_ROOT = Path(__file__).resolve().parents[1]
load_dotenv(PROJECT_ROOT / ".env")

from backend.db import close_pool, connection, open_pool
from backend.object_store import (
    ObjectStorageError,
    SkillSquareObjectStore,
    StoredObject,
    object_ref_from_row,
    parse_reference,
)

def _is_sha256(value: object) -> bool:
    text = str(value or "")
    return len(text) == 64 and all(char in "0123456789abcdef" for char in text)


def _local_content(reference: str, expected_sha256: str) -> bytes:
    location = parse_reference(reference)
    if location.provider != "local":
        raise ObjectStorageError("迁移源不是本地对象")
    path = (PROJECT_ROOT / location.object_key).resolve()
    if PROJECT_ROOT.resolve() not in path.parents or not path.is_file():
        raise ObjectStorageError(f"本地文件不存在：{location.object_key}")
    content = path.read_bytes()
    actual = hashlib.sha256(content).hexdigest()
    if expected_sha256 and actual != expected_sha256:
        raise ObjectStorageError(f"本地文件摘要不一致：{location.object_key}")
    return content


def _location_values(location: StoredObject) -> tuple[str, str, str, str, str]:
    return location.database_values()


def migrate(*, dry_run: bool = False) -> dict[str, Any]:
    store = SkillSquareObjectStore(PROJECT_ROOT)
    if store.backend != "s3":
        raise ObjectStorageError("迁移命令要求 SKILL_SQUARE_OBJECT_STORAGE_BACKEND=minio 或 s3")
    store.ensure_ready()
    summary: dict[str, Any] = {
        "dry_run": dry_run,
        "submissions_migrated": 0,
        "submissions_already_s3": 0,
        "artifacts_migrated": 0,
        "artifacts_already_s3": 0,
        "warnings": [],
    }
    open_pool()
    try:
        with connection() as conn:
            submissions = conn.execute(
                """
                select id, public_id, original_filename, archive_path, artifact_sha256,
                       file_size_bytes, archive_storage_provider, archive_bucket,
                       archive_object_key, archive_version_id
                from skill_square.submissions
                where archive_path is not null
                order by id
                """
            ).fetchall()

        for raw in submissions:
            row = dict(raw)
            reference = str(row["archive_path"])
            digest = str(row.get("artifact_sha256") or "")
            try:
                current = parse_reference(reference)
                if current.provider == "s3":
                    store.read_bytes(
                        object_ref_from_row(
                            row,
                            prefix="archive",
                            legacy_field="archive_path",
                            digest_field="artifact_sha256",
                            size_field="file_size_bytes",
                        ),
                        expected_sha256=digest if _is_sha256(digest) else "",
                    )
                    summary["submissions_already_s3"] += 1
                    continue
                content = _local_content(reference, digest if _is_sha256(digest) else "")
                actual = hashlib.sha256(content).hexdigest()
                filename = str(row.get("original_filename") or Path(current.object_key).name)
                if dry_run:
                    summary["submissions_migrated"] += 1
                    continue
                stored = store.put_submission(row["public_id"], filename, content, sha256=actual)
                store.read_bytes(stored, expected_sha256=actual)
                with connection() as conn:
                    with conn.transaction():
                        conn.execute(
                            """
                            update skill_square.submissions
                            set archive_path = %s, archive_storage_provider = %s,
                                archive_bucket = %s, archive_object_key = %s,
                                archive_version_id = %s, artifact_sha256 = %s
                            where id = %s and archive_path = %s
                            """,
                            (*_location_values(stored), actual, row["id"], reference),
                        )
                summary["submissions_migrated"] += 1
            except ObjectStorageError as exc:
                summary["warnings"].append(
                    {"kind": "submission", "id": row["public_id"], "message": str(exc)}
                )

        with connection() as conn:
            versions = conn.execute(
                """
                select v.id, v.public_id, v.source_artifact_path, v.published_artifact_path,
                       v.source_storage_provider, v.source_bucket, v.source_object_key, v.source_version_id,
                       v.published_storage_provider, v.published_bucket, v.published_object_key,
                       v.published_version_id,
                       v.source_artifact_sha256, v.published_artifact_sha256,
                       s.public_id as submission_public_id, s.original_filename,
                       s.archive_path as submission_archive_path,
                       s.archive_storage_provider as submission_storage_provider,
                       s.archive_bucket as submission_bucket,
                       s.archive_object_key as submission_object_key,
                       s.archive_version_id as submission_version_id
                from skill_square.skill_artifact_versions v
                join skill_square.submissions s on s.id = v.submission_id
                order by v.id
                """
            ).fetchall()

        for raw in versions:
            row = dict(raw)
            source_reference = str(row["source_artifact_path"])
            published_reference = str(row["published_artifact_path"])
            try:
                source_digest = str(row["source_artifact_sha256"])
                published_digest = str(row["published_artifact_sha256"])
                source_location = parse_reference(source_reference)
                if source_location.provider != "s3":
                    migrated_submission_reference = str(row.get("submission_archive_path") or "")
                    migrated_submission = parse_reference(migrated_submission_reference)
                    if migrated_submission.provider == "s3":
                        source_stored = store.stat(
                            object_ref_from_row(
                                row,
                                prefix="submission",
                                legacy_field="submission_archive_path",
                            ),
                            expected_sha256=source_digest,
                        )
                    else:
                        source_content = _local_content(source_reference, source_digest)
                        if dry_run:
                            source_stored = source_location
                        else:
                            source_stored = store.put_submission(
                                row["submission_public_id"],
                                str(row.get("original_filename") or Path(source_location.object_key).name),
                                source_content,
                                sha256=source_digest,
                            )
                    if not dry_run:
                        store.read_bytes(source_stored, expected_sha256=source_digest)
                else:
                    source_stored = store.stat(
                        object_ref_from_row(
                            row,
                            prefix="source",
                            legacy_field="source_artifact_path",
                            digest_field="source_artifact_sha256",
                        ),
                        expected_sha256=source_digest,
                    )

                published_location = parse_reference(published_reference)
                if published_location.provider != "s3":
                    published_content = _local_content(published_reference, published_digest)
                    if dry_run:
                        published_stored = published_location
                    else:
                        published_stored = store.put_artifact(published_content, sha256=published_digest)
                        store.read_bytes(published_stored, expected_sha256=published_digest)
                    migrated = True
                else:
                    published_stored = store.stat(
                        object_ref_from_row(
                            row,
                            prefix="published",
                            legacy_field="published_artifact_path",
                            digest_field="published_artifact_sha256",
                        ),
                        expected_sha256=published_digest,
                    )
                    migrated = False

                if not dry_run:
                    with connection() as conn:
                        with conn.transaction():
                            conn.execute(
                                """
                                update skill_square.skill_artifact_versions
                                set source_artifact_path = %s, source_storage_provider = %s,
                                    source_bucket = %s, source_object_key = %s, source_version_id = %s,
                                    published_artifact_path = %s, published_storage_provider = %s,
                                    published_bucket = %s, published_object_key = %s,
                                    published_version_id = %s
                                where id = %s
                                """,
                                (
                                    *_location_values(source_stored),
                                    *_location_values(published_stored),
                                    row["id"],
                                ),
                            )
                if migrated:
                    summary["artifacts_migrated"] += 1
                else:
                    summary["artifacts_already_s3"] += 1
            except ObjectStorageError as exc:
                summary["warnings"].append(
                    {"kind": "artifact", "id": row["public_id"], "message": str(exc)}
                )
    finally:
        close_pool()
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Migrate Skill Square files to configured S3 storage")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--fail-on-warning", action="store_true")
    args = parser.parse_args()
    result = migrate(dry_run=args.dry_run)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 1 if args.fail_on_warning and result["warnings"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
