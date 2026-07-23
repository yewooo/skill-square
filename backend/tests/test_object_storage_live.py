from __future__ import annotations

import asyncio
import hashlib
import os
import secrets
import unittest
from io import BytesIO
from pathlib import Path
from unittest.mock import patch
from zipfile import ZIP_DEFLATED, ZipFile

from dotenv import load_dotenv


PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(PROJECT_ROOT / ".env")

from backend.auth import Identity
from backend.db import close_pool, connection, open_pool
from backend.main import (
    _object_store,
    _publish_submission_artifact,
    _submission_object,
    delete_submission,
    submit_zip,
)
from fastapi import UploadFile


def _archive(name: str) -> bytes:
    output = BytesIO()
    skill_md = f"""---
name: {name}
description: Live MinIO migration smoke test.
license: MIT
---

# MinIO migration smoke test
""".encode()
    with ZipFile(output, "w", compression=ZIP_DEFLATED) as archive:
        archive.writestr("SKILL.md", skill_md)
    return output.getvalue()


@unittest.skipUnless(
    os.getenv("SKILL_SQUARE_LIVE_STORAGE_TESTS") == "1",
    "requires local PostgreSQL and MinIO",
)
class LiveObjectStorageFlowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        open_pool()

    @classmethod
    def tearDownClass(cls) -> None:
        close_pool()

    def test_upload_publish_probe_and_delete(self) -> None:
        with connection() as conn:
            user = conn.execute(
                """
                select id, public_id, external_user_id, issuer, subject, email,
                       display_name, avatar_url, role
                from skill_square.app_users
                where role = 'user'
                order by id limit 1
                """
            ).fetchone()
        self.assertIsNotNone(user)
        identity = Identity(**dict(user))
        name = f"minio-migration-smoke-{secrets.token_hex(4)}"
        content = _archive(name)
        result = asyncio.run(
            submit_zip(
                identity,
                archive=UploadFile(BytesIO(content), filename=f"{name}.zip"),
                title="MinIO migration smoke",
                description="Temporary live verification",
                category="开发工具",
                license="MIT",
                version="0.0.1",
                save_as_draft=True,
            )
        )
        public_id = result["public_id"]
        try:
            with connection() as conn:
                submission = dict(
                    conn.execute(
                        "select * from skill_square.submissions where public_id = %s",
                        (public_id,),
                    ).fetchone()
                )
            self.assertEqual(submission["archive_storage_provider"], "s3")
            self.assertTrue(submission["archive_version_id"])
            self.assertEqual(
                _object_store().read_bytes(
                    _submission_object(submission),
                    expected_sha256=hashlib.sha256(content).hexdigest(),
                ),
                content,
            )

            class RollbackProbe(Exception):
                pass

            try:
                with connection() as conn:
                    with conn.transaction():
                        source = _object_store().stat(
                            _submission_object(submission),
                            expected_sha256=submission["artifact_sha256"],
                        )
                        with patch.object(_object_store(), "put_artifact", return_value=source):
                            version = _publish_submission_artifact(conn, submission)
                        self.assertEqual(version["source_version_id"], submission["archive_version_id"])
                        self.assertEqual(version["published_version_id"], submission["archive_version_id"])
                        raise RollbackProbe
            except RollbackProbe:
                pass
        finally:
            delete_submission(public_id, identity)

        with connection() as conn:
            remaining = conn.execute(
                "select count(*) as count from skill_square.submissions where public_id = %s",
                (public_id,),
            ).fetchone()["count"]
        self.assertEqual(remaining, 0)


if __name__ == "__main__":
    unittest.main()
