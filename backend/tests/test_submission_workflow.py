from __future__ import annotations

import unittest
from unittest.mock import MagicMock, patch

from fastapi import HTTPException
from psycopg.errors import UniqueViolation

from backend.auth import Identity
from backend.main import ReviewRequest, review_submission
from backend.object_store import StoredObject
from backend.submission_workflow import TRANSITIONS, WorkflowStateError, require_transition


class SubmissionWorkflowTests(unittest.TestCase):
    @staticmethod
    def _result(value=None) -> MagicMock:
        result = MagicMock()
        result.fetchone.return_value = value
        return result

    def test_every_declared_transition_reaches_its_frozen_target(self) -> None:
        for action, transition in TRANSITIONS.items():
            for source in transition.allowed_from:
                with self.subTest(action=action, source=source):
                    self.assertEqual(require_transition(action, source).target, transition.target)

    def test_illegal_state_transitions_fail_closed(self) -> None:
        all_states = {
            "draft",
            "pending_review",
            "changes_requested",
            "approved",
            "rejected",
            "withdrawn",
            "unpublished",
        }
        for action, transition in TRANSITIONS.items():
            for source in all_states - transition.allowed_from:
                with self.subTest(action=action, source=source):
                    with self.assertRaises(WorkflowStateError):
                        require_transition(action, source)

    def test_review_publish_success_records_the_approved_state(self) -> None:
        admin = Identity(
            id=9,
            public_id="sq_admin",
            external_user_id="agent-admin",
            issuer="https://agent.example.test",
            subject="agent-admin",
            display_name="Admin",
            role="admin",
        )
        submission = {
            "id": 12,
            "public_id": "SUB-1",
            "status": "pending_review",
            "source_type": "zip",
        }
        updated = {**submission, "status": "approved"}
        database = MagicMock()
        database.execute.side_effect = [
            self._result(submission),
            self._result(updated),
            self._result(),
            self._result(),
        ]
        context = MagicMock()
        context.__enter__.return_value = database
        context.__exit__.return_value = False
        transaction = MagicMock()
        transaction.__enter__.return_value = None
        transaction.__exit__.return_value = False
        database.transaction.return_value = transaction
        artifact = {
            "public_id": "sav_1",
            "runtime_policy": "instruction_only_allowed",
        }

        with patch("backend.main.connection", return_value=context), patch(
            "backend.main.assert_submission_security_approvable"
        ), patch("backend.main._publish_submission_artifact", return_value=artifact):
            result = review_submission(
                "SUB-1",
                ReviewRequest(decision="approve", comment="审核通过"),
                admin,
            )

        self.assertEqual(result["status"], "approved")

    def test_publication_conflict_marks_only_the_unbound_object_for_reconciliation(self) -> None:
        admin = Identity(
            id=9,
            public_id="sq_admin",
            external_user_id="agent-admin",
            issuer="https://agent.example.test",
            subject="agent-admin",
            display_name="Admin",
            role="admin",
        )
        submission = {
            "id": 12,
            "public_id": "SUB-1",
            "status": "pending_review",
            "source_type": "zip",
        }
        database = MagicMock()
        database.execute.return_value = self._result(submission)
        context = MagicMock()
        context.__enter__.return_value = database
        context.__exit__.return_value = False
        transaction = MagicMock()
        transaction.__enter__.return_value = None
        transaction.__exit__.return_value = False
        database.transaction.return_value = transaction
        uploaded = StoredObject(
            "s3",
            "skill-square-artifacts",
            "sha256/aa/artifact.zip",
            "version-1",
            "a" * 64,
            42,
        )

        def conflict(*_args, **kwargs):
            kwargs["publication_tracker"]["object"] = uploaded
            raise UniqueViolation("duplicate version")

        with patch("backend.main.connection", return_value=context), patch(
            "backend.main.assert_submission_security_approvable"
        ), patch("backend.main._publish_submission_artifact", side_effect=conflict), patch(
            "backend.main.mark_unbound_object_orphaned"
        ) as mark_orphaned:
            with self.assertRaises(HTTPException) as raised:
                review_submission(
                    "SUB-1",
                    ReviewRequest(decision="approve", comment="审核通过"),
                    admin,
                )

        self.assertEqual(raised.exception.status_code, 409)
        mark_orphaned.assert_called_once()
        self.assertEqual(mark_orphaned.call_args.args[0], uploaded)


if __name__ == "__main__":
    unittest.main()
