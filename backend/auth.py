from __future__ import annotations

import base64
import hashlib
import os
import re
import secrets
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from typing import Annotated, Literal
from urllib.parse import urlencode, urlparse

import httpx
import jwt
from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response
from fastapi.responses import RedirectResponse
from jwt.algorithms import RSAAlgorithm
from pydantic import BaseModel

from backend.db import connection


SESSION_COOKIE_NAME = "skill_square_session"
CSRF_COOKIE_NAME = "skill_square_csrf"
CSRF_HEADER_NAME = "X-CSRF-Token"
SESSION_DAYS = 7
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
router = APIRouter()


class Identity(BaseModel):
    id: int
    public_id: str
    external_user_id: str
    issuer: str
    subject: str
    email: str | None = None
    display_name: str
    avatar_url: str | None = None
    role: Literal["user", "admin"]


class PublicIdentity(BaseModel):
    id: str
    issuer: str
    subject: str
    display_name: str
    avatar_url: str | None = None
    role: Literal["user", "admin"]


@dataclass(frozen=True)
class OidcClientSettings:
    issuer: str
    client_id: str
    client_secret: str
    callback_url: str


def _https_or_local_url(value: str, *, field: str) -> str:
    normalized = value.strip().rstrip("/")
    parsed = urlparse(normalized)
    local_http = parsed.scheme == "http" and parsed.hostname in {"127.0.0.1", "localhost", "::1"}
    if parsed.scheme != "https" and not local_http:
        raise RuntimeError(f"{field} 必须使用 HTTPS；本地回环地址允许 HTTP。")
    if not parsed.netloc or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise RuntimeError(f"{field} 不是允许的绝对 URL。")
    return normalized


@lru_cache(maxsize=1)
def oidc_client_settings() -> OidcClientSettings:
    issuer = _https_or_local_url(
        os.getenv("SKILL_SQUARE_OIDC_ISSUER", "http://127.0.0.1:8000"),
        field="SKILL_SQUARE_OIDC_ISSUER",
    )
    client_id = os.getenv("SKILL_SQUARE_OIDC_CLIENT_ID", "skill-square-web").strip()
    client_secret = os.getenv("SKILL_SQUARE_OIDC_CLIENT_SECRET", "").strip()
    callback_url = _https_or_local_url(
        os.getenv(
            "SKILL_SQUARE_OIDC_CALLBACK_URL",
            "http://127.0.0.1:15188/auth/agent/callback",
        ),
        field="SKILL_SQUARE_OIDC_CALLBACK_URL",
    )
    if not client_id or len(client_id) > 128:
        raise RuntimeError("SKILL_SQUARE_OIDC_CLIENT_ID 配置无效。")
    if len(client_secret) < 32:
        raise RuntimeError("SKILL_SQUARE_OIDC_CLIENT_SECRET 至少需要 32 个字符。")
    return OidcClientSettings(issuer, client_id, client_secret, callback_url)


def reset_oidc_client_cache() -> None:
    oidc_client_settings.cache_clear()


def _provider_document(settings: OidcClientSettings) -> dict:
    response = httpx.get(
        f"{settings.issuer}/.well-known/openid-configuration",
        timeout=5,
        headers={"Accept": "application/json"},
        trust_env=False,
    )
    response.raise_for_status()
    document = response.json()
    if document.get("issuer") != settings.issuer:
        raise HTTPException(status_code=502, detail="Agent OIDC issuer 与配置不一致")
    for name in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
        endpoint = str(document.get(name) or "")
        parsed = urlparse(endpoint)
        issuer = urlparse(settings.issuer)
        if (parsed.scheme, parsed.netloc) != (issuer.scheme, issuer.netloc):
            raise HTTPException(status_code=502, detail=f"Agent OIDC {name} 来源不受信任")
    if "S256" not in document.get("code_challenge_methods_supported", []):
        raise HTTPException(status_code=502, detail="Agent OIDC 不支持 PKCE S256")
    if document.get("authorization_response_iss_parameter_supported") is not True:
        raise HTTPException(status_code=502, detail="Agent OIDC 未声明授权响应 iss")
    return document


def _relative_return_to(value: str | None) -> str:
    candidate = str(value or "/").strip()
    if not candidate.startswith("/") or candidate.startswith("//") or "\\" in candidate:
        return "/"
    parsed = urlparse(candidate)
    if parsed.scheme or parsed.netloc:
        return "/"
    return candidate[:1000]


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _cookie_secure() -> bool:
    raw = os.getenv("SKILL_SQUARE_COOKIE_SECURE", "0").strip()
    if raw not in {"0", "1"}:
        raise RuntimeError("SKILL_SQUARE_COOKIE_SECURE 必须是 0 或 1。")
    return raw == "1"


def _set_session_cookies(response: Response, token: str) -> None:
    secure = _cookie_secure()
    max_age = SESSION_DAYS * 24 * 60 * 60
    response.set_cookie(
        SESSION_COOKIE_NAME,
        token,
        max_age=max_age,
        httponly=True,
        secure=secure,
        samesite="lax",
        path="/",
    )
    response.set_cookie(
        CSRF_COOKIE_NAME,
        secrets.token_urlsafe(24),
        max_age=max_age,
        httponly=False,
        secure=secure,
        samesite="lax",
        path="/",
    )


def _clear_session_cookies(response: Response) -> None:
    response.delete_cookie(SESSION_COOKIE_NAME, path="/")
    response.delete_cookie(CSRF_COOKIE_NAME, path="/")


def _load_session_identity(request: Request) -> Identity | None:
    token = request.cookies.get(SESSION_COOKIE_NAME, "").strip()
    if not token or len(token) > 256:
        return None
    with connection() as conn:
        row = conn.execute(
            """
            select u.id, u.public_id, u.external_user_id, u.issuer, u.subject, u.email,
                   u.display_name, u.avatar_url, u.role, s.id as session_id
            from skill_square.web_sessions s
            join skill_square.app_users u on u.id = s.user_id
            where s.token_hash = %s and s.revoked_at is null and s.expires_at > now()
            """,
            (_token_hash(token),),
        ).fetchone()
        if row:
            conn.execute(
                "update skill_square.web_sessions set last_seen_at = now() where id = %s",
                (row["session_id"],),
            )
            conn.commit()
    if not row:
        return None
    row = dict(row)
    row.pop("session_id", None)
    return Identity(**row)


def _require_session_csrf(request: Request) -> None:
    if request.method in SAFE_METHODS:
        return
    cookie = request.cookies.get(CSRF_COOKIE_NAME, "")
    header = request.headers.get(CSRF_HEADER_NAME, "")
    if not cookie or not header or not secrets.compare_digest(cookie, header):
        raise HTTPException(status_code=403, detail="CSRF 校验失败")


def _demo_auth_enabled() -> bool:
    return os.getenv("SKILL_SQUARE_DEMO_AUTH", "0").strip() == "1"


def _trust_agent_admin_role() -> bool:
    raw = os.getenv("SKILL_SQUARE_TRUST_AGENT_ADMIN_ROLE", "0").strip()
    if raw not in {"0", "1"}:
        raise RuntimeError("SKILL_SQUARE_TRUST_AGENT_ADMIN_ROLE 必须是 0 或 1。")
    return raw == "1"


def _square_role_from_claims(claims: dict) -> Literal["user", "admin"]:
    agent_role = str(claims.get("agent_role") or "user").strip().lower()
    if agent_role not in {"user", "admin"}:
        raise HTTPException(status_code=401, detail="Agent ID Token 角色声明无效")
    if agent_role == "admin" and _trust_agent_admin_role():
        return "admin"
    return "user"


def get_identity(
    request: Request,
    x_demo_user: Annotated[str | None, Header(alias="X-Demo-User")] = None,
    x_demo_role: Annotated[str | None, Header(alias="X-Demo-Role")] = None,
) -> Identity:
    identity = _load_session_identity(request)
    if identity is not None:
        _require_session_csrf(request)
        return identity
    if not _demo_auth_enabled():
        raise HTTPException(status_code=401, detail="请先使用 Agent 账号登录")
    role = "admin" if x_demo_role == "admin" else "user"
    external_id = x_demo_user or ("demo-admin" if role == "admin" else "demo-user")
    email = "admin@skillsquare.local" if role == "admin" else "demo.user@skillsquare.local"
    display_name = "审核管理员" if role == "admin" else "演示用户"
    issuer = "urn:skill-square:demo"
    with connection() as conn:
        row = conn.execute(
            """
            insert into skill_square.app_users
              (external_user_id, identity_source, issuer, subject, email, display_name, role)
            values (%s, 'demo', %s, %s, %s, %s, %s)
            on conflict (issuer, subject) do update
            set email = excluded.email, display_name = excluded.display_name, role = excluded.role
            returning id, public_id, external_user_id, issuer, subject, email, display_name, avatar_url, role
            """,
            (external_id, issuer, external_id, email, display_name, role),
        ).fetchone()
        conn.commit()
    return Identity(**row)


@router.get("/auth/agent/start")
def start_agent_login(
    return_to: str = "/",
    prompt: Literal["login"] | None = None,
) -> RedirectResponse:
    settings = oidc_client_settings()
    discovery = _provider_document(settings)
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
    expires_at = datetime.now(UTC) + timedelta(minutes=5)
    with connection() as conn:
        conn.execute("delete from skill_square.oidc_login_transactions where expires_at <= now()")
        conn.execute(
            """
            insert into skill_square.oidc_login_transactions
              (state_hash, issuer, nonce, code_verifier, return_to, expires_at)
            values (%s, %s, %s, %s, %s, %s)
            """,
            (_token_hash(state), settings.issuer, nonce, verifier, _relative_return_to(return_to), expires_at),
        )
        conn.commit()
    parameters = {
        "response_type": "code",
        "client_id": settings.client_id,
        "redirect_uri": settings.callback_url,
        "scope": "openid profile",
        "state": state,
        "nonce": nonce,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    if prompt == "login":
        parameters["prompt"] = "login"
    query = urlencode(parameters)
    return RedirectResponse(f'{discovery["authorization_endpoint"]}?{query}', status_code=302)


def _single_query_value(request: Request, name: str) -> str:
    values = request.query_params.getlist(name)
    return values[0] if len(values) == 1 else ""


def _verified_id_token(
    id_token: str,
    *,
    settings: OidcClientSettings,
    discovery: dict,
    nonce: str,
) -> dict:
    jwks_response = httpx.get(
        str(discovery["jwks_uri"]),
        timeout=5,
        headers={"Accept": "application/json"},
        trust_env=False,
    )
    jwks_response.raise_for_status()
    keys = jwks_response.json().get("keys", [])
    header = jwt.get_unverified_header(id_token)
    if header.get("alg") != "RS256" or not header.get("kid"):
        raise HTTPException(status_code=401, detail="Agent ID Token 签名头无效")
    matches = [item for item in keys if item.get("kid") == header["kid"] and item.get("alg") == "RS256"]
    if len(matches) != 1:
        raise HTTPException(status_code=401, detail="Agent ID Token kid 不受信任")
    try:
        claims = jwt.decode(
            id_token,
            RSAAlgorithm.from_jwk(matches[0]),
            algorithms=["RS256"],
            issuer=settings.issuer,
            audience=settings.client_id,
            leeway=60,
            options={"require": ["iss", "sub", "aud", "exp", "iat", "nonce"]},
        )
    except jwt.PyJWTError as exc:
        raise HTTPException(status_code=401, detail="Agent ID Token 校验失败") from exc
    if not isinstance(claims.get("aud"), str) or claims["aud"] != settings.client_id:
        raise HTTPException(status_code=401, detail="Agent ID Token audience 无效")
    if not secrets.compare_digest(str(claims.get("nonce") or ""), nonce):
        raise HTTPException(status_code=401, detail="Agent ID Token nonce 无效")
    subject = str(claims.get("sub") or "")
    if not re.fullmatch(r"usr_[0-9a-f]{32}", subject):
        raise HTTPException(status_code=401, detail="Agent ID Token subject 无效")
    return claims


@router.get("/auth/agent/callback")
def agent_login_callback(request: Request) -> RedirectResponse:
    settings = oidc_client_settings()
    state = _single_query_value(request, "state")
    callback_issuer = _single_query_value(request, "iss")
    code = _single_query_value(request, "code")
    error = _single_query_value(request, "error")
    if not state or callback_issuer != settings.issuer:
        raise HTTPException(status_code=400, detail="OIDC state 或 issuer 无效")
    with connection() as conn:
        transaction = conn.execute(
            """
            update skill_square.oidc_login_transactions
            set consumed_at = now()
            where state_hash = %s and issuer = %s and consumed_at is null and expires_at > now()
            returning nonce, code_verifier, return_to
            """,
            (_token_hash(state), settings.issuer),
        ).fetchone()
        conn.commit()
    if not transaction:
        raise HTTPException(status_code=400, detail="OIDC 登录请求已过期或已使用")
    if error:
        raise HTTPException(status_code=400, detail=f"Agent 拒绝登录：{error}")
    if not code:
        raise HTTPException(status_code=400, detail="OIDC 回调缺少授权码")

    discovery = _provider_document(settings)
    token_response = httpx.post(
        str(discovery["token_endpoint"]),
        auth=(settings.client_id, settings.client_secret),
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": settings.callback_url,
            "code_verifier": transaction["code_verifier"],
        },
        timeout=8,
        headers={"Accept": "application/json"},
        trust_env=False,
    )
    if token_response.status_code != 200:
        raise HTTPException(status_code=502, detail="Agent OIDC Token 交换失败")
    token_payload = token_response.json()
    claims = _verified_id_token(
        str(token_payload.get("id_token") or ""),
        settings=settings,
        discovery=discovery,
        nonce=transaction["nonce"],
    )
    subject = str(claims["sub"])
    display_name = str(claims.get("name") or claims.get("preferred_username") or subject)[:120]
    avatar_url = str(claims.get("picture") or "")[:1000] or None
    square_role = _square_role_from_claims(claims)
    sync_agent_role = _trust_agent_admin_role()
    raw_session = secrets.token_urlsafe(32)
    session_id = f"sqs_{uuid.uuid4().hex}"
    expires_at = datetime.now(UTC) + timedelta(days=SESSION_DAYS)
    with connection() as conn:
        user = conn.execute(
            """
            insert into skill_square.app_users as existing
              (external_user_id, identity_source, issuer, subject, display_name, avatar_url, role)
            values (%s, 'oidc', %s, %s, %s, %s, %s)
            on conflict (issuer, subject) do update
            set display_name = excluded.display_name,
                avatar_url = excluded.avatar_url,
                role = case when %s then excluded.role else existing.role end
            returning id, public_id
            """,
            (
                subject,
                settings.issuer,
                subject,
                display_name,
                avatar_url,
                square_role,
                sync_agent_role,
            ),
        ).fetchone()
        previous_token = request.cookies.get(SESSION_COOKIE_NAME, "").strip()
        if previous_token:
            conn.execute(
                """
                update skill_square.web_sessions
                set revoked_at = now()
                where token_hash = %s and revoked_at is null
                """,
                (_token_hash(previous_token),),
            )
        conn.execute(
            """
            insert into skill_square.web_sessions (id, token_hash, user_id, expires_at)
            values (%s, %s, %s, %s)
            """,
            (session_id, _token_hash(raw_session), user["id"], expires_at),
        )
        conn.commit()
    response = RedirectResponse(_relative_return_to(transaction["return_to"]), status_code=302)
    _set_session_cookies(response, raw_session)
    return response


@router.get("/api/v1/me", response_model=PublicIdentity)
def current_user(identity: Annotated[Identity, Depends(get_identity)]) -> PublicIdentity:
    return PublicIdentity(
        id=identity.public_id,
        issuer=identity.issuer,
        subject=identity.subject,
        display_name=identity.display_name,
        avatar_url=identity.avatar_url,
        role=identity.role,
    )


@router.post("/auth/logout", status_code=204)
def logout(request: Request, response: Response) -> Response:
    token = request.cookies.get(SESSION_COOKIE_NAME, "")
    if token:
        _require_session_csrf(request)
        with connection() as conn:
            conn.execute(
                "update skill_square.web_sessions set revoked_at = now() where token_hash = %s and revoked_at is null",
                (_token_hash(token),),
            )
            conn.commit()
    _clear_session_cookies(response)
    response.status_code = 204
    return response
