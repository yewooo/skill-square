from __future__ import annotations

import unittest
from unittest.mock import MagicMock, patch

from backend.catalog import download_public_artifact


class ArtifactDownloadTests(unittest.TestCase):
    def test_download_does_not_hold_a_database_lock_while_reading_object_storage(self) -> None:
        row = {
            "id": 17,
            "public_id": "sav_demo",
            "slug": "demo-skill",
            "version": "1.0.0",
            "published_artifact_path": "storage/artifacts/demo.zip",
            "published_storage_provider": "local",
            "published_bucket": "",
            "published_object_key": "storage/artifacts/demo.zip",
            "published_version_id": "",
            "published_artifact_sha256": "a" * 64,
            "artifact_size_bytes": 7,
        }
        reader = MagicMock()
        reader.execute.return_value.fetchone.return_value = row
        reader_context = MagicMock()
        reader_context.__enter__.return_value = reader
        reader_context.__exit__.return_value = False

        counter = MagicMock()
        counter_context = MagicMock()
        counter_context.__enter__.return_value = counter
        counter_context.__exit__.return_value = False

        with patch(
            "backend.catalog.connection",
            side_effect=[reader_context, counter_context],
        ), patch("backend.catalog._read_storage_bytes", return_value=b"archive"):
            response = download_public_artifact("sav_demo")

        select_sql = reader.execute.call_args.args[0].lower()
        update_sql = counter.execute.call_args.args[0].lower()
        self.assertNotIn("for update", select_sql)
        self.assertIn("download_count = download_count + 1", update_sql)
        reader.transaction.assert_not_called()
        counter.commit.assert_called_once()
        self.assertEqual(response.headers["content-length"], "7")


if __name__ == "__main__":
    unittest.main()
