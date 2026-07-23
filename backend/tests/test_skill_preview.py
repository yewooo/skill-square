from __future__ import annotations

import tempfile
import unittest
import hashlib
from pathlib import Path
from unittest.mock import MagicMock, patch
from zipfile import ZipFile

from fastapi import HTTPException

from backend.catalog import preview_public_artifact_file


def connection_context(connection: MagicMock) -> MagicMock:
    context = MagicMock()
    context.__enter__.return_value = connection
    context.__exit__.return_value = False
    return context


class PublicSkillFilePreviewTests(unittest.TestCase):
    def test_rejects_parent_path_before_database_access(self) -> None:
        with self.assertRaises(HTTPException) as raised:
            preview_public_artifact_file("sav_demo", "../secret.txt")
        self.assertEqual(raised.exception.status_code, 400)

    @patch("backend.catalog.connection")
    def test_returns_safe_text_from_immutable_zip(self, mocked_connection: MagicMock) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            artifact = root / "artifact.zip"
            with ZipFile(artifact, "w") as archive:
                archive.writestr("SKILL.md", "# Demo\n\nSafe preview")
            artifact_digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
            connection = MagicMock()
            connection.execute.return_value.fetchone.return_value = {
                "published_artifact_path": "artifact.zip",
                "published_artifact_sha256": artifact_digest,
                "path": "SKILL.md",
                "size_bytes": 21,
                "media_type": "text/markdown",
                "file_kind": "skill",
                "sha256": "a" * 64,
            }
            mocked_connection.return_value = connection_context(connection)

            with patch("backend.catalog._published_object", return_value="artifact.zip"), patch(
                "backend.catalog._read_storage_bytes",
                return_value=artifact.read_bytes(),
            ):
                result = preview_public_artifact_file("sav_demo", "SKILL.md")

        self.assertEqual(result["path"], "SKILL.md")
        self.assertIn("Safe preview", result["content"])
        self.assertEqual(result["digest"], f"sha256:{'a' * 64}")


if __name__ == "__main__":
    unittest.main()
