from __future__ import annotations

import hashlib
import time
import unittest
from unittest.mock import patch

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

from backend.archive import canonical_json_bytes
from backend.integration import (
    ALLOWED_SCOPES,
    DynamicAnalysisCompleteRequest,
    IntegrationProblem,
    _assert_installable,
    _consume_response,
    _frozen_payload,
    _idempotency_hash,
    _relative_path,
    _resolution_response,
    _validated_execution_profile,
    _verify_client_assertion,
    integration_settings,
    reset_integration_settings_cache,
)


class IntegrationProtocolTests(unittest.TestCase):
    def setUp(self) -> None:
        self.private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.jwk = RSAAlgorithm.to_jwk(self.private_key.public_key(), as_dict=True)
        self.jwk.update({"kid": "integration-test", "alg": "RS256", "use": "sig"})
        self.environment = patch.dict(
            "os.environ",
            {
                "SKILL_SQUARE_INSTALL_TOKEN_SECRET": "test-install-token-secret-at-least-32-bytes",
                "SKILL_SQUARE_AGENT_CLIENT_ID": "agent-primary",
                "SKILL_SQUARE_AGENT_INTEGRATION_JWKS_URI": "https://agent.example.test/.well-known/integration-jwks.json",
                "SKILL_SQUARE_API_ORIGIN": "https://skills-api.example.test",
                "SKILL_SQUARE_WEB_ORIGIN": "https://skills.example.test",
                "SKILL_SQUARE_AGENT_INSTALL_URL": "https://agent.example.test/skills/install",
            },
            clear=False,
        )
        self.environment.start()
        reset_integration_settings_cache()

    def tearDown(self) -> None:
        self.environment.stop()
        reset_integration_settings_cache()

    def assertion(self, **overrides) -> str:
        settings = integration_settings()
        now = int(time.time())
        claims = {
            "iss": "agent-primary",
            "sub": "agent-primary",
            "aud": settings.token_audience,
            "iat": now,
            "exp": now + 60,
            "jti": "assert_once",
        }
        claims.update(overrides)
        return jwt.encode(
            claims,
            self.private_key,
            algorithm="RS256",
            headers={"kid": "integration-test", "typ": "JWT"},
        )

    def jwks_response(self, *_args, **_kwargs) -> httpx.Response:
        request = httpx.Request("GET", integration_settings().client_jwks_uri)
        return httpx.Response(200, json={"keys": [self.jwk]}, request=request)

    def test_return_path_and_idempotency_key_are_strict(self) -> None:
        self.assertEqual(_relative_path("/skills/one?q=1"), "/skills/one?q=1")
        with self.assertRaises(IntegrationProblem):
            _relative_path("//evil.example/path")
        self.assertEqual(len(_idempotency_hash("stable-key-123")), 64)
        with self.assertRaises(IntegrationProblem):
            _idempotency_hash("short")

    def test_dynamic_analysis_uses_narrow_machine_scopes_and_fixed_runner(self) -> None:
        self.assertIn("dynamic_analysis:claim", ALLOWED_SCOPES)
        self.assertIn("dynamic_analysis:complete", ALLOWED_SCOPES)
        payload = DynamicAnalysisCompleteRequest(
            status="completed",
            artifact_digest="sha256:" + "a" * 64,
            runner="opensandbox",
            effective_isolation="container",
            environment_digest="sha256:" + "b" * 64,
            result_summary={"network_attempts": 0},
        )
        self.assertEqual(payload.runner, "opensandbox")
        with self.assertRaises(Exception):
            DynamicAnalysisCompleteRequest(
                status="completed",
                artifact_digest="sha256:" + "a" * 64,
                runner="local",
                effective_isolation="container",
                environment_digest="sha256:" + "b" * 64,
            )

    def test_script_content_can_install_while_execution_review_is_pending(self) -> None:
        _assert_installable({
            "distribution_status": "published",
            "revocation_status": "active",
            "install_policy": "install_allowed",
            "execution_policy": "review_required",
        })
        with self.assertRaises(IntegrationProblem) as context:
            _assert_installable({
                "distribution_status": "published",
                "revocation_status": "active",
                "install_policy": "install_blocked",
                "execution_policy": "blocked",
            })
        self.assertEqual(context.exception.code, "artifact_not_installable")

    def execution_profile(self) -> dict:
        return {
            "schema_version": "skill_execution_profile.v2",
            "profile_id": "sep_example",
            "artifact_version_id": "sav_example",
            "artifact_digest": "sha256:" + "a" * 64,
            "approval_revision": "script_review_v2",
            "entrypoints": [{
                "id": "evaluate",
                "source_path": "scripts/evaluation.py",
                "source_sha256": "e" * 64,
                "language_runtime": "python-3.11",
                "adapter": {
                    "id": "mcp-evaluation-v1",
                    "digest": "sha256:" + "f" * 64,
                },
                "input_schema": {"type": "object"},
                "output_schema": {"type": "object"},
            }],
            "runtime_image": {
                "id": "agent-studio-mcp-eval-runtime",
                "digest": "sha256:" + "1" * 64,
            },
            "environment_digest": "sha256:" + "2" * 64,
            "capabilities": {
                "network_mode": "reviewed_providers",
                "mcp_provider_ids": ["mcp.eval.production"],
                "model_profile_ids": ["model.eval.deepseek"],
                "subprocess_policy": "none",
                "max_cases": 10,
                "max_model_calls": 80,
                "max_tool_calls_per_case": 20,
                "max_wall_time_seconds": 300,
            },
            "reviewed_at": "2026-07-28T12:00:00+00:00",
            "reviewed_by": "sq_admin",
        }

    def test_resolution_freezes_verified_full_execution_profile(self) -> None:
        profile = self.execution_profile()
        profile_digest = hashlib.sha256(canonical_json_bytes(profile)).hexdigest()
        row = {
            "skill_public_id": "sk_example",
            "artifact_version_public_id": "sav_example",
            "published_artifact_sha256": "a" * 64,
            "normalized_manifest_sha256": "b" * 64,
            "requested_capabilities_sha256": "c" * 64,
            "runtime_policy": "sandboxed_script_allowed",
            "install_policy": "install_allowed",
            "content_mode": "resources_with_scripts",
            "execution_policy": "sandboxed_allowed",
            "execution_profile_id": "sep_example",
            "execution_profile_digest": profile_digest,
            "execution_profile": profile,
            "execution_profile_row_digest": profile_digest,
            "execution_profile_status": "active",
        }
        validated = _validated_execution_profile(row)
        frozen = _frozen_payload(row, validated)
        self.assertEqual(frozen["execution_profile_id"], "sep_example")
        self.assertEqual(frozen["execution_profile_digest"], "sha256:" + profile_digest)
        self.assertEqual(
            frozen["execution_profile"]["capabilities"]["mcp_provider_ids"],
            ["mcp.eval.production"],
        )
        self.assertEqual(frozen["execution_policy"], "sandboxed_allowed")

    def test_execution_profile_digest_mismatch_fails_closed(self) -> None:
        profile = self.execution_profile()
        row = {
            "artifact_version_public_id": "sav_example",
            "published_artifact_sha256": "a" * 64,
            "execution_policy": "sandboxed_allowed",
            "execution_profile_id": "sep_example",
            "execution_profile_digest": "d" * 64,
            "execution_profile": profile,
            "execution_profile_row_digest": "d" * 64,
            "execution_profile_status": "active",
        }
        with self.assertRaises(IntegrationProblem) as context:
            _validated_execution_profile(row)
        self.assertEqual(context.exception.code, "install_intent_changed")

    def test_resolve_and_consume_responses_include_full_execution_profile(self) -> None:
        profile = self.execution_profile()
        profile_digest = "sha256:" + hashlib.sha256(canonical_json_bytes(profile)).hexdigest()
        intent = {
            "id": "inti_example",
            "resolution_id": "res_example",
            "status": "resolved",
            "bound_agent_client_id": "agent-primary",
            "frozen_skill_id": "sk_example",
            "frozen_artifact_version_id": "sav_example",
            "frozen_published_artifact_digest": "sha256:" + "a" * 64,
            "frozen_normalized_manifest_digest": "sha256:" + "b" * 64,
            "frozen_runtime_policy": "sandboxed_script_allowed",
            "frozen_install_policy": "install_allowed",
            "frozen_content_mode": "resources_with_scripts",
            "frozen_execution_policy": "sandboxed_allowed",
            "frozen_execution_profile_id": "sep_example",
            "frozen_execution_profile_digest": profile_digest,
            "frozen_execution_profile": profile,
            "frozen_requested_capabilities_digest": "sha256:" + "c" * 64,
            "resolution_payload_digest": "sha256:" + "d" * 64,
            "expires_at": "2026-07-28T12:05:00+00:00",
            "square_return_path": "/skills/mcp-builder",
            "skill_display_name": "MCP Builder",
            "skill_version": "1.1.0",
            "publisher_name": "Skill Square",
            "skill_license": "MIT",
            "artifact_size_bytes": 4096,
            "frozen_manifest": {},
        }
        resolved = _resolution_response(intent)
        consumed = _consume_response({**intent, "status": "consumed"})
        self.assertEqual(resolved["execution_profile"], profile)
        self.assertEqual(consumed["execution_profile"], profile)

    @patch("backend.integration.httpx.get")
    def test_private_key_jwt_requires_exact_string_audience(self, mocked_get) -> None:
        mocked_get.side_effect = self.jwks_response
        claims = _verify_client_assertion(self.assertion(), "agent-primary")
        self.assertEqual(claims["jti"], "assert_once")
        with self.assertRaises(IntegrationProblem):
            _verify_client_assertion(
                self.assertion(aud=[integration_settings().token_audience]),
                "agent-primary",
            )


if __name__ == "__main__":
    unittest.main()
