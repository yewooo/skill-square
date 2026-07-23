from __future__ import annotations

import unittest
from datetime import UTC, datetime
from unittest.mock import MagicMock, patch

from backend.auth import Identity
from backend.main import (
    AdminQueueReadItem,
    AdminQueueReadRequest,
    admin_queue,
    admin_submission_notifications,
    mark_admin_queue_read,
)


ADMIN = Identity(
    id=7,
    public_id="sq_usr_admin000000000000",
    external_user_id="demo-admin",
    issuer="urn:skill-square:demo",
    subject="demo-admin",
    display_name="审核管理员",
    role="admin",
)


def connection_context(connection: MagicMock) -> MagicMock:
    context = MagicMock()
    context.__enter__.return_value = connection
    context.__exit__.return_value = False
    return context


class AdminQueueTests(unittest.TestCase):
    @patch("backend.main.connection")
    def test_queue_applies_server_side_filters(self, mocked_connection: MagicMock) -> None:
        connection = MagicMock()
        connection.execute.return_value.fetchall.return_value = []
        mocked_connection.return_value = connection_context(connection)

        result = admin_queue(
            ADMIN,
            status="pending_review",
            q="research",
            source_type="repository",
            skill_type="scripted",
            repository_sync_status="failed",
        )

        self.assertEqual(result, [])
        query, parameters = connection.execute.call_args.args
        self.assertIn("s.source_type = %s", query)
        self.assertIn("s.skill_type = %s", query)
        self.assertIn("s.repository_sync_status = %s", query)
        self.assertEqual(
            parameters,
            ["pending_review", "%research%", "%research%", "%research%", "repository", "scripted", "failed"],
        )

    @patch("backend.main.connection")
    def test_notifications_only_return_unread_status_counts(self, mocked_connection: MagicMock) -> None:
        connection = MagicMock()
        connection.execute.return_value.fetchall.return_value = [
            {"status": "pending_review", "count": 2},
            {"status": "approved", "count": 1},
        ]
        mocked_connection.return_value = connection_context(connection)

        result = admin_submission_notifications(ADMIN)

        self.assertEqual(result["total_unread"], 3)
        self.assertEqual(result["unread"]["pending_review"], 2)
        self.assertEqual(result["unread"]["approved"], 1)
        self.assertEqual(result["unread"]["rejected"], 0)
        query, parameters = connection.execute.call_args.args
        self.assertIn("r.seen_updated_at is null or s.updated_at > r.seen_updated_at", query)
        self.assertEqual(parameters[0], ADMIN.id)

    @patch("backend.main.connection")
    def test_mark_read_uses_the_version_observed_by_the_browser(self, mocked_connection: MagicMock) -> None:
        connection = MagicMock()
        cursor = MagicMock()
        cursor.rowcount = 1
        connection.execute.return_value = cursor
        mocked_connection.return_value = connection_context(connection)
        observed_at = datetime(2026, 7, 17, 9, 30, tzinfo=UTC)

        result = mark_admin_queue_read(
            "pending_review",
            AdminQueueReadRequest(items=[AdminQueueReadItem(public_id="SUB-20260717-ABC123", updated_at=observed_at)]),
            ADMIN,
        )

        self.assertEqual(result, {"status": "pending_review", "marked": 1})
        query, parameters = connection.execute.call_args.args
        self.assertIn("least(s.updated_at, %s)", query)
        self.assertIn("greatest(", query)
        self.assertEqual(parameters, (ADMIN.id, observed_at, "SUB-20260717-ABC123", "pending_review"))


if __name__ == "__main__":
    unittest.main()
