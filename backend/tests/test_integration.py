from __future__ import annotations

import time
import unittest
from unittest.mock import patch

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

from backend.integration import (
    ALLOWED_SCOPES,
    DynamicAnalysisCompleteRequest,
    IntegrationProblem,
    _idempotency_hash,
    _relative_path,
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
