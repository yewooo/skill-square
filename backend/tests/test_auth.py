from __future__ import annotations

import os
import time
import unittest
from datetime import UTC, datetime
from unittest.mock import MagicMock, patch

import httpx
import jwt
from fastapi import HTTPException
from starlette.requests import Request
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

from backend.auth import (
    Identity,
    OidcClientSettings,
    _load_session_identity,
    _relative_return_to,
    _square_role_from_claims,
    _verified_id_token,
    current_user,
    get_identity,
    start_agent_login,
)
from backend.main import _assert_runtime_auth_configuration


class OidcClientTests(unittest.TestCase):
    def setUp(self) -> None:
        self.private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.jwk = RSAAlgorithm.to_jwk(self.private_key.public_key(), as_dict=True)
        self.jwk.update({"kid": "test-key", "alg": "RS256", "use": "sig"})
        self.settings = OidcClientSettings(
            issuer="https://agent.example.test",
            client_id="skill-square-web",
            client_secret="client-secret-that-is-long-enough-for-tests",
            callback_url="https://skills.example.test/auth/agent/callback",
        )
        self.discovery = {"jwks_uri": "https://agent.example.test/.well-known/jwks.json"}

    def token(self, **overrides) -> str:
        now = int(time.time())
        claims = {
            "iss": self.settings.issuer,
            "sub": "usr_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "aud": self.settings.client_id,
            "exp": now + 300,
            "iat": now,
            "nonce": "expected-nonce",
            "name": "OIDC User",
        }
        claims.update(overrides)
        return jwt.encode(
            claims,
            self.private_key,
            algorithm="RS256",
            headers={"kid": "test-key", "typ": "JWT"},
        )

    def jwks_response(self, *_args, **_kwargs) -> httpx.Response:
        request = httpx.Request("GET", self.discovery["jwks_uri"])
        return httpx.Response(200, json={"keys": [self.jwk]}, request=request)

    def test_return_to_only_accepts_square_relative_paths(self) -> None:
        self.assertEqual(_relative_return_to("/skills/one?q=1"), "/skills/one?q=1")
        self.assertEqual(_relative_return_to("https://evil.test"), "/")
        self.assertEqual(_relative_return_to("//evil.test/path"), "/")
        self.assertEqual(_relative_return_to("/safe\\evil"), "/")

    def test_start_login_forwards_one_shot_prompt(self) -> None:
        database = MagicMock()
        database.__enter__.return_value = MagicMock()
        with patch("backend.auth.oidc_client_settings", return_value=self.settings), patch(
            "backend.auth._provider_document",
            return_value={"authorization_endpoint": "https://agent.example.test/oauth2/authorize"},
        ), patch("backend.auth.connection", return_value=database):
            response = start_agent_login("/me", prompt="login")
        query = httpx.QueryParams(response.headers["location"].split("?", 1)[1])
        self.assertEqual(query["prompt"], "login")

    def test_current_user_exposes_square_public_id_only(self) -> None:
        public = current_user(
            Identity(
                id=42,
                public_id="sq_usr_0123456789abcdef0123",
                external_user_id="usr_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                issuer=self.settings.issuer,
                subject="usr_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                display_name="OIDC User",
                role="user",
            )
        )
        self.assertEqual(public.id, "sq_usr_0123456789abcdef0123")
        self.assertNotIn("external_user_id", public.model_dump())
        self.assertNotIn(42, public.model_dump().values())

    @patch("backend.auth.httpx.get")
    def test_valid_id_token_is_verified_with_exact_nonce_and_audience(self, mocked_get) -> None:
        mocked_get.side_effect = self.jwks_response
        claims = _verified_id_token(
            self.token(),
            settings=self.settings,
            discovery=self.discovery,
            nonce="expected-nonce",
        )
        self.assertEqual(claims["sub"], "usr_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")

    @patch("backend.auth.httpx.get")
    def test_array_audience_is_rejected_in_v1(self, mocked_get) -> None:
        mocked_get.side_effect = self.jwks_response
        with self.assertRaises(Exception):
            _verified_id_token(
                self.token(aud=[self.settings.client_id]),
                settings=self.settings,
                discovery=self.discovery,
                nonce="expected-nonce",
            )

    @patch("backend.auth.httpx.get")
    def test_nonce_mismatch_is_rejected(self, mocked_get) -> None:
        mocked_get.side_effect = self.jwks_response
        with self.assertRaises(Exception):
            _verified_id_token(
                self.token(),
                settings=self.settings,
                discovery=self.discovery,
                nonce="other-nonce",
            )

    def test_agent_admin_role_requires_explicit_trust(self) -> None:
        with patch.dict(os.environ, {"SKILL_SQUARE_TRUST_AGENT_ADMIN_ROLE": "0"}):
            self.assertEqual(_square_role_from_claims({"agent_role": "admin"}), "user")
        with patch.dict(os.environ, {"SKILL_SQUARE_TRUST_AGENT_ADMIN_ROLE": "1"}):
            self.assertEqual(_square_role_from_claims({"agent_role": "admin"}), "admin")

    def test_unknown_agent_role_is_rejected(self) -> None:
        with self.assertRaises(Exception):
            _square_role_from_claims({"agent_role": "owner"})

    def test_demo_headers_cannot_create_an_identity(self) -> None:
        request = Request(
            {
                "type": "http",
                "method": "GET",
                "path": "/api/v1/me",
                "headers": [
                    (b"x-demo-user", b"forged-user"),
                    (b"x-demo-role", b"admin"),
                ],
            }
        )
        with patch("backend.auth._load_session_identity", return_value=None), patch.dict(
            os.environ,
            {"SKILL_SQUARE_DEMO_AUTH": "1"},
            clear=False,
        ):
            with self.assertRaises(HTTPException) as raised:
                get_identity(request)
        self.assertEqual(raised.exception.status_code, 401)

    def test_removed_demo_auth_setting_fails_startup_validation(self) -> None:
        with patch.dict(
            os.environ,
            {"SKILL_SQUARE_DEMO_AUTH": "1"},
            clear=False,
        ):
            with self.assertRaisesRegex(RuntimeError, "has been removed"):
                _assert_runtime_auth_configuration()

    def test_recent_session_does_not_write_last_seen_on_every_request(self) -> None:
        now = datetime.now(UTC)
        row = {
            "id": 42,
            "public_id": "sq_usr_0123456789abcdef0123",
            "external_user_id": "usr_external",
            "issuer": self.settings.issuer,
            "subject": "usr_subject",
            "email": None,
            "display_name": "OIDC User",
            "avatar_url": None,
            "role": "user",
            "session_id": 7,
            "last_seen_at": now,
        }
        database = MagicMock()
        database.execute.return_value.fetchone.return_value = row
        context = MagicMock()
        context.__enter__.return_value = database
        context.__exit__.return_value = False
        request = Request(
            {
                "type": "http",
                "method": "GET",
                "path": "/api/v1/me",
                "headers": [(b"cookie", b"skill_square_session=session-token")],
            }
        )

        with patch("backend.auth.connection", return_value=context):
            identity = _load_session_identity(request)

        self.assertEqual(identity.id, 42)
        self.assertEqual(database.execute.call_count, 1)
        database.commit.assert_not_called()


if __name__ == "__main__":
    unittest.main()
