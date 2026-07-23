from __future__ import annotations

import unittest
from datetime import UTC, datetime
from unittest.mock import MagicMock, patch

from fastapi import HTTPException

from backend.collections import (
    COLLECTION_ITEM_SELECT,
    CollectionItemInput,
    get_public_collection,
    list_public_collections,
    replace_collection_items,
    serialize_collection,
)


def connection_context(connection: MagicMock) -> MagicMock:
    context = MagicMock()
    context.__enter__.return_value = connection
    context.__exit__.return_value = False
    return context


class PublicCollectionTests(unittest.TestCase):
    @patch("backend.collections.connection")
    def test_list_returns_empty_catalog_without_extra_item_query(self, mocked_connection: MagicMock) -> None:
        connection = MagicMock()
        connection.execute.return_value.fetchall.return_value = []
        mocked_connection.return_value = connection_context(connection)

        result = list_public_collections()

        self.assertEqual(result, {"items": [], "total": 0})
        self.assertEqual(connection.execute.call_count, 1)

    @patch("backend.collections.connection")
    def test_detail_hides_unpublished_collection(self, mocked_connection: MagicMock) -> None:
        connection = MagicMock()
        connection.execute.return_value.fetchone.return_value = None
        mocked_connection.return_value = connection_context(connection)

        with self.assertRaises(HTTPException) as raised:
            get_public_collection("draft-collection")

        self.assertEqual(raised.exception.status_code, 404)

    def test_preview_keeps_total_metrics_but_only_returns_four_skills(self) -> None:
        row = {
            "public_id": "col_demo",
            "slug": "demo",
            "title": "Demo",
            "description": "Demo collection",
            "theme": "violet",
            "icon": "workflow",
            "curator_name": "Skill Square 精选",
            "curator_external_id": "skill-square-curator",
            "published_at": datetime(2026, 7, 20, tzinfo=UTC),
            "updated_at": datetime(2026, 7, 20, tzinfo=UTC),
        }
        skills = [
            {"skill_id": f"skill-{index}", "latest_version": {"download_count": index}}
            for index in range(1, 6)
        ]

        result = serialize_collection(row, skills, preview=True)

        self.assertEqual(result["skill_count"], 5)
        self.assertEqual(result["total_downloads"], 15)
        self.assertEqual(len(result["skills"]), 4)

    def test_collection_items_only_resolve_active_published_artifacts(self) -> None:
        self.assertIn("av.distribution_status = 'published'", COLLECTION_ITEM_SELECT)
        self.assertIn("av.revocation_status = 'active'", COLLECTION_ITEM_SELECT)

    def test_collection_editor_rejects_duplicate_skill(self) -> None:
        connection = MagicMock()
        items = [
            CollectionItemInput(skill_id="sk_demo", note="first"),
            CollectionItemInput(skill_id="sk_demo", note="duplicate"),
        ]

        with self.assertRaises(HTTPException) as raised:
            replace_collection_items(connection, 1, items)

        self.assertEqual(raised.exception.status_code, 422)
        connection.execute.assert_not_called()


if __name__ == "__main__":
    unittest.main()
