from __future__ import annotations

import hashlib
import os
import tempfile
import unittest
from io import BytesIO
from pathlib import Path
from unittest.mock import MagicMock, patch

from backend.object_store import (
    ObjectStorageError,
    ObjectStoreSettings,
    SkillSquareObjectStore,
    StoredObject,
    object_ref_from_row,
    parse_reference,
)


class ObjectReferenceTests(unittest.TestCase):
    def test_parses_s3_reference(self) -> None:
        location = parse_reference("s3://skill-square-artifacts/sha256/ab/demo.zip")
        self.assertEqual(location.provider, "s3")
        self.assertEqual(location.bucket, "skill-square-artifacts")
        self.assertEqual(location.object_key, "sha256/ab/demo.zip")

    def test_rejects_local_parent_traversal(self) -> None:
        with self.assertRaises(ObjectStorageError):
            parse_reference("storage/../secret.zip")

    def test_database_row_is_authoritative_and_requires_s3_version(self) -> None:
        reference = object_ref_from_row(
            {
                "published_storage_provider": "s3",
                "published_bucket": "skill-square-artifacts",
                "published_object_key": "sha256/ab/demo.zip",
                "published_version_id": "version-1",
                "published_artifact_path": "s3://wrong/legacy.zip",
                "published_artifact_sha256": "a" * 64,
                "artifact_size_bytes": 42,
            },
            prefix="published",
            legacy_field="published_artifact_path",
            digest_field="published_artifact_sha256",
            size_field="artifact_size_bytes",
        )
        self.assertEqual(reference.bucket, "skill-square-artifacts")
        self.assertEqual(reference.version_id, "version-1")
        self.assertEqual(reference.sha256, "a" * 64)
        with self.assertRaises(ObjectStorageError):
            object_ref_from_row(
                {
                    "published_storage_provider": "s3",
                    "published_bucket": "skill-square-artifacts",
                    "published_object_key": "sha256/ab/demo.zip",
                    "published_version_id": "",
                },
                prefix="published",
                legacy_field="published_artifact_path",
            )

    def test_production_rejects_implicit_local_backend(self) -> None:
        with patch.dict(
            os.environ,
            {"SKILL_SQUARE_ENV": "production"},
            clear=True,
        ):
            with self.assertRaises(ObjectStorageError):
                ObjectStoreSettings.from_env()

    def test_production_worker_requires_distinct_minio_credentials(self) -> None:
        environment = {
            "SKILL_SQUARE_ENV": "production",
            "SKILL_SQUARE_OBJECT_STORAGE_BACKEND": "minio",
            "SKILL_SQUARE_OBJECT_STORAGE_ENDPOINT": "https://minio.example.test",
            "SKILL_SQUARE_MINIO_ACCESS_KEY": "square-api",
            "SKILL_SQUARE_MINIO_SECRET_KEY": "square-api-secret",
            "SKILL_SQUARE_WORKER_MINIO_ACCESS_KEY": "square-worker",
            "SKILL_SQUARE_WORKER_MINIO_SECRET_KEY": "square-worker-secret",
        }
        with patch.dict(os.environ, environment, clear=True):
            settings = ObjectStoreSettings.from_env(
                credential_profile="security_worker"
            )
        self.assertEqual(settings.access_key, "square-worker")

        environment["SKILL_SQUARE_WORKER_MINIO_ACCESS_KEY"] = "square-api"
        environment["SKILL_SQUARE_WORKER_MINIO_SECRET_KEY"] = "square-api-secret"
        with patch.dict(os.environ, environment, clear=True):
            with self.assertRaisesRegex(ObjectStorageError, "不得复用"):
                ObjectStoreSettings.from_env(
                    credential_profile="security_worker"
                )


class LocalObjectStoreTests(unittest.TestCase):
    def test_submission_round_trip_and_delete(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            content = b"demo skill archive"
            digest = hashlib.sha256(content).hexdigest()
            store = SkillSquareObjectStore(
                Path(directory),
                ObjectStoreSettings(
                    backend="local",
                    endpoint_url="",
                    region="us-east-1",
                    access_key="",
                    secret_key="",
                    submissions_bucket="skill-square-submissions",
                    artifacts_bucket="skill-square-artifacts",
                ),
            )
            stored = store.put_submission("SUB-DEMO", "original.zip", content, sha256=digest)
            self.assertEqual(stored.provider, "local")
            self.assertEqual(store.read_bytes(stored.reference, expected_sha256=digest), content)
            store.delete(stored.reference)
            with self.assertRaises(ObjectStorageError):
                store.read_bytes(stored.reference)

    def test_artifact_is_content_addressed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            content = b"immutable artifact"
            digest = hashlib.sha256(content).hexdigest()
            store = SkillSquareObjectStore(
                Path(directory),
                ObjectStoreSettings("local", "", "us-east-1", "", "", "submissions", "artifacts"),
            )
            first = store.put_artifact(content, sha256=digest)
            second = store.put_artifact(content, sha256=digest)
            self.assertEqual(first.reference, second.reference)
            self.assertIn(digest, first.object_key)

    def test_streaming_path_upload_and_verified_download(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source.zip"
            source.write_bytes(b"streamed object" * 1024)
            store = SkillSquareObjectStore(
                root,
                ObjectStoreSettings("local", "", "us-east-1", "", "", "submissions", "artifacts"),
            )
            stored = store.put_submission_from_path("SUB-STREAM", "source.zip", source)
            destination = root / "downloads" / "result.zip"
            downloaded = store.download_to_path(stored, destination)
            self.assertEqual(destination.read_bytes(), source.read_bytes())
            self.assertEqual(downloaded.sha256, stored.sha256)

    def test_security_report_is_content_addressed_and_verifiable(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            content = b'{"bomFormat":"CycloneDX"}'
            digest = hashlib.sha256(content).hexdigest()
            store = SkillSquareObjectStore(
                Path(directory),
                ObjectStoreSettings("local", "", "us-east-1", "", "", "submissions", "artifacts"),
            )
            stored = store.put_security_report(
                "sec_demo",
                "cyclonedx_sbom",
                content,
                sha256=digest,
                media_type="application/vnd.cyclonedx+json",
            )
            self.assertIn(digest, stored.object_key)
            self.assertEqual(
                store.read_bytes(stored, expected_sha256=digest),
                content,
            )


class S3ObjectStorePolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.store = SkillSquareObjectStore(
            Path("/tmp/skill-square-test"),
            ObjectStoreSettings(
                backend="s3",
                endpoint_url="http://127.0.0.1:19000",
                region="us-east-1",
                access_key="square",
                secret_key="secret",
                submissions_bucket="skill-square-submissions",
                artifacts_bucket="skill-square-artifacts",
            ),
        )
        self.client = MagicMock()
        self.store._s3_client = self.client

    def test_submission_upload_records_version(self) -> None:
        content = b"submission"
        digest = hashlib.sha256(content).hexdigest()
        self.client.put_object.return_value = {"VersionId": "version-1"}
        stored = self.store.put_submission("SUB-1", "original.zip", content, sha256=digest)
        self.assertEqual(stored.reference, "s3://skill-square-submissions/submissions/SUB-1/original.zip")
        self.assertEqual(stored.version_id, "version-1")
        self.client.put_object.assert_called_once()

    def test_stat_recovers_current_object_version(self) -> None:
        content = b"submission"
        digest = hashlib.sha256(content).hexdigest()
        self.client.head_object.return_value = {
            "VersionId": "version-current",
            "Metadata": {"sha256": digest},
        }
        stored = self.store.stat(
            "s3://skill-square-submissions/submissions/SUB-1/original.zip",
            expected_sha256=digest,
        )
        self.assertEqual(stored.version_id, "version-current")

    def test_read_uses_frozen_version_id(self) -> None:
        content = b"versioned submission"
        digest = hashlib.sha256(content).hexdigest()
        body = BytesIO(content)
        self.client.get_object.return_value = {"Body": body}
        reference = StoredObject(
            "s3",
            "skill-square-submissions",
            "submissions/SUB-1/original.zip",
            "version-frozen",
            digest,
            len(content),
        )
        self.assertEqual(self.store.read_bytes(reference), content)
        self.client.get_object.assert_called_once_with(
            Bucket="skill-square-submissions",
            Key="submissions/SUB-1/original.zip",
            VersionId="version-frozen",
        )

    def test_stat_rejects_digest_metadata_mismatch(self) -> None:
        self.client.head_object.return_value = {
            "VersionId": "version-current",
            "Metadata": {"sha256": "0" * 64},
        }
        with self.assertRaises(ObjectStorageError):
            self.store.stat(
                "s3://skill-square-submissions/submissions/SUB-1/original.zip",
                expected_sha256="1" * 64,
            )

    def test_rejects_cross_platform_bucket_reference(self) -> None:
        with self.assertRaises(ObjectStorageError):
            self.store.read_bytes("s3://agent-user-files/users/demo/file.zip")

    def test_business_code_cannot_delete_published_artifact(self) -> None:
        with self.assertRaises(ObjectStorageError):
            self.store.delete("s3://skill-square-artifacts/sha256/ab/demo.zip")

    def test_presigned_download_is_pinned_to_version(self) -> None:
        self.client.generate_presigned_url.return_value = "http://example.test/download"
        reference = StoredObject(
            "s3",
            "skill-square-artifacts",
            "sha256/ab/demo.zip",
            "version-fixed",
            "a" * 64,
            42,
        )
        self.assertEqual(self.store.presign_get(reference), "http://example.test/download")
        self.client.generate_presigned_url.assert_called_once_with(
            "get_object",
            Params={
                "Bucket": "skill-square-artifacts",
                "Key": "sha256/ab/demo.zip",
                "VersionId": "version-fixed",
            },
            ExpiresIn=60,
        )


if __name__ == "__main__":
    unittest.main()
