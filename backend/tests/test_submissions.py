from __future__ import annotations

import unittest
from unittest.mock import MagicMock, patch

from backend.auth import Identity
from backend.main import my_submissions


class MySubmissionsQueryTests(unittest.TestCase):
    @patch("backend.main.connection")
    def test_creator_join_keeps_submission_columns_unambiguous(self, mocked_connection) -> None:
        connection = MagicMock()
        connection.execute.return_value.fetchall.return_value = []
        context = MagicMock()
        context.__enter__.return_value = connection
        context.__exit__.return_value = False
        mocked_connection.return_value = context

        rows = my_submissions(
            Identity(
                id=42,
                public_id="sq_usr_0123456789abcdef0123",
                external_user_id="demo-user",
                issuer="urn:skill-square:demo",
                subject="demo-user",
                display_name="Demo User",
                role="user",
            )
        )

        self.assertEqual(rows, [])
        query, parameters = connection.execute.call_args.args
        self.assertIn("s.description", query)
        self.assertIn("s.category", query)
        self.assertIn("s.license", query)
        self.assertIn("where s.submitter_id", query)
        self.assertIn("order by s.updated_at", query)
        self.assertEqual(parameters, (42,))


if __name__ == "__main__":
    unittest.main()
