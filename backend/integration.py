from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from io import BytesIO
from pathlib import Path
from typing import Annotated, Any, Callable, Literal
from urllib.parse import urlparse

import httpx
import jwt
from fastapi import APIRouter, Depends, Header, Request
from fastapi.responses import JSONResponse, StreamingResponse
from jwt.algorithms import RSAAlgorithm
from psycopg.errors import UniqueViolation
from pydantic import BaseModel, ConfigDict, Field

from backend.archive import canonical_json_bytes
from backend.auth import Identity, get_identity
from backend.db import connection
from backend.object_store import (
    ObjectStorageError,
    ObjectStoreSettings,
    SkillSquareObjectStore,
    object_ref_from_row,
)


router = APIRouter(tags=["integration"])
ALLOWED_SCOPES = frozenset(
    {
        "install_intent:resolve",
        "install_intent:consume",
        "install_intent:cancel",
        "artifact:read",
        "artifact_trust:read",
        "dynamic_analysis:claim",
        "dynamic_analysis:complete",
    }
)
INTENT_TTL = timedelta(minutes=5)
SERVICE_TOKEN_TTL = timedelta(minutes=5)
DOWNLOAD_GRANT_TTL = timedelta(seconds=60)
DOWNLOAD_RECOVERY_TTL = timedelta(hours=24)
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


@lru_cache(maxsize=8)
def _cached_object_store(project_root: str, settings: ObjectStoreSettings) -> SkillSquareObjectStore:
    return SkillSquareObjectStore(Path(project_root), settings)


def _object_store() -> SkillSquareObjectStore:
    root = Path(__file__).resolve().parents[1]
    return _cached_object_store(str(root), ObjectStoreSettings.from_env())


class IntegrationProblem(Exception):
    def __init__(self, status: int, code: str, title: str) -> None:
        super().__init__(title)
        self.status = status
        self.code = code
        self.title = title


async def integration_problem_handler(request: Request, exc: IntegrationProblem) -> JSONResponse:
    return JSONResponse(
        {
            "type": f"https://skills.example/problems/{exc.code}",
            "title": exc.title,
            "status": exc.status,
            "code": exc.code,
            "request_id": str(getattr(request.state, "request_id", "")),
        },
        status_code=exc.status,
        media_type="application/problem+json",
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )


@dataclass(frozen=True)
class IntegrationSettings:
    client_id: str
    client_jwks_uri: str
    api_origin: str
    web_origin: str
    agent_install_url: str
    token_secret: bytes

    @property
    def token_audience(self) -> str:
        return f"{self.api_origin}/api/v1/integration/token"


@dataclass(frozen=True)
class MachineContext:
    client_id: str
    scopes: frozenset[str]


def _absolute_url(value: str, *, field: str, allow_path: bool = False) -> str:
    normalized = value.strip().rstrip("/")
    parsed = urlparse(normalized)
    local_http = parsed.scheme == "http" and parsed.hostname in {"127.0.0.1", "localhost", "::1"}
    if parsed.scheme != "https" and not local_http:
        raise RuntimeError(f"{field} 必须使用 HTTPS；本地回环地址允许 HTTP。")
    if not parsed.netloc or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise RuntimeError(f"{field} 不是允许的绝对 URL。")
    if not allow_path and parsed.path not in {"", "/"}:
        raise RuntimeError(f"{field} 只能配置 Origin，不能包含路径。")
    return normalized


@lru_cache(maxsize=1)
def integration_settings() -> IntegrationSettings:
    client_id = os.getenv("SKILL_SQUARE_AGENT_CLIENT_ID", "agent-primary").strip()
    if not client_id or len(client_id) > 128:
        raise RuntimeError("SKILL_SQUARE_AGENT_CLIENT_ID 配置无效。")
    jwks_uri = _absolute_url(
        os.getenv(
            "SKILL_SQUARE_AGENT_INTEGRATION_JWKS_URI",
            "http://127.0.0.1:8000/.well-known/integration-jwks.json",
        ),
        field="SKILL_SQUARE_AGENT_INTEGRATION_JWKS_URI",
        allow_path=True,
    )
    api_origin = _absolute_url(
        os.getenv("SKILL_SQUARE_API_ORIGIN", "http://127.0.0.1:18188"),
        field="SKILL_SQUARE_API_ORIGIN",
    )
    web_origin = _absolute_url(
        os.getenv("SKILL_SQUARE_WEB_ORIGIN", "http://127.0.0.1:15188"),
        field="SKILL_SQUARE_WEB_ORIGIN",
    )
    agent_install_url = _absolute_url(
        os.getenv("SKILL_SQUARE_AGENT_INSTALL_URL", "http://127.0.0.1:8000/skills/install"),
        field="SKILL_SQUARE_AGENT_INSTALL_URL",
        allow_path=True,
    )
    secret = os.getenv("SKILL_SQUARE_INSTALL_TOKEN_SECRET", "").encode("utf-8")
    if len(secret) < 32:
        raise RuntimeError("SKILL_SQUARE_INSTALL_TOKEN_SECRET 至少需要 32 个字节。")
    return IntegrationSettings(client_id, jwks_uri, api_origin, web_origin, agent_install_url, secret)


def reset_integration_settings_cache() -> None:
    integration_settings.cache_clear()


class InstallIntentCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    artifact_version_id: str = Field(pattern=r"^sav_[A-Za-z0-9_-]{8,80}$")
    agent_client_id: str = Field(min_length=1, max_length=128)
    square_return_path: str = Field(default="/", max_length=1000)


class ConsumeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    consent_confirmed_at: datetime
    agent_policy_revision: str = Field(min_length=1, max_length=128)


class DownloadGrantRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    artifact_version_id: str = Field(pattern=r"^sav_[A-Za-z0-9_-]{8,80}$")
    published_artifact_digest: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")


class CancelRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(default="user_cancelled", min_length=1, max_length=80)


class DynamicAnalysisCompleteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["completed", "failed"]
    artifact_digest: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    runner: Literal["opensandbox"]
    effective_isolation: Literal["container", "microvm_class"]
    environment_digest: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    result_summary: dict[str, Any] = Field(default_factory=dict)
    failure_code: str | None = Field(default=None, max_length=100)
    failure_message: str | None = Field(default=None, max_length=1000)


def _now() -> datetime:
    return datetime.now(UTC)


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _public_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex}"


def _derived_token(kind: str, public_id: str) -> str:
    digest = hmac.new(
        integration_settings().token_secret,
        f"{kind}:{public_id}".encode("utf-8"),
        hashlib.sha256,
    ).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _relative_path(value: str) -> str:
    candidate = str(value or "/").strip()
    parsed = urlparse(candidate)
    if (
        not candidate.startswith("/")
        or candidate.startswith("//")
        or "\\" in candidate
        or parsed.scheme
        or parsed.netloc
    ):
        raise IntegrationProblem(400, "invalid_request", "square_return_path 必须是站内相对路径")
    return candidate


def _idempotency_hash(value: str | None) -> str:
    normalized = str(value or "").strip()
    if not 8 <= len(normalized) <= 200 or any(ord(char) < 33 or ord(char) > 126 for char in normalized):
        raise IntegrationProblem(400, "invalid_request", "缺少或无效的 Idempotency-Key")
    return _hash(normalized)


def _digest_label(value: str) -> str:
    return f"sha256:{value}"


def _audit(
    conn,
    event_type: str,
    *,
    actor_type: str,
    actor_id: str | None = None,
    client_id: str | None = None,
    skill_id: str | None = None,
    artifact_version_id: str | None = None,
    intent_id: str | None = None,
    resolution_id: str | None = None,
    result: str = "success",
    reason_code: str | None = None,
) -> None:
    conn.execute(
        """
        insert into skill_square.integration_audit_events
          (event_type, actor_type, actor_id_hash, client_id, skill_id, artifact_version_id,
           intent_id, resolution_id, result, reason_code)
        values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        """,
        (
            event_type,
            actor_type,
            _hash(actor_id) if actor_id else None,
            client_id,
            skill_id,
            artifact_version_id,
            intent_id,
            resolution_id,
            result,
            reason_code,
        ),
    )


def _artifact_query(where: str) -> str:
    return f"""
        select v.id as artifact_db_id, v.public_id as artifact_version_public_id,
               v.version, v.published_artifact_sha256, v.normalized_manifest_sha256,
               v.requested_capabilities_sha256, v.artifact_size_bytes,
               v.normalized_manifest, v.runtime_policy,
               v.install_policy, v.content_mode, v.execution_policy,
               v.execution_profile_id, v.execution_profile_digest,
               v.distribution_status,
               v.revocation_status, v.published_artifact_path,
               s.public_id as skill_public_id, s.slug, s.display_name, s.license,
               u.display_name as publisher_name
        from skill_square.skill_artifact_versions v
        join skill_square.skills s on s.id = v.skill_id
        join skill_square.app_users u on u.id = s.publisher_id
        where {where}
    """


def _assert_installable(row) -> None:
    if not row:
        raise IntegrationProblem(404, "artifact_version_not_found", "Skill 版本不存在")
    if row["distribution_status"] != "published" or row["revocation_status"] != "active":
        raise IntegrationProblem(410, "artifact_revoked", "Skill 版本已下架或安全撤销")
    if row["install_policy"] != "install_allowed":
        raise IntegrationProblem(403, "artifact_not_installable", "当前版本不允许 v1 安装")


def _intent_response(row) -> dict:
    settings = integration_settings()
    token = _derived_token("intent", row["id"])
    return {
        "intent_id": row["id"],
        "status": row["status"],
        "launch_url": f"{settings.agent_install_url}#intent={token}",
        "return_url": f"{settings.web_origin}{row['square_return_path']}",
        "expires_at": row["expires_at"],
    }


@router.post("/api/v1/install-intents", status_code=201)
def create_install_intent(
    payload: InstallIntentCreate,
    identity: Annotated[Identity, Depends(get_identity)],
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
) -> dict:
    settings = integration_settings()
    if payload.agent_client_id != settings.client_id:
        raise IntegrationProblem(400, "invalid_request", "未知 Agent Client")
    return_path = _relative_path(payload.square_return_path)
    idem_hash = _idempotency_hash(idempotency_key)
    with connection() as conn:
        artifact = conn.execute(
            _artifact_query("v.public_id = %s"),
            (payload.artifact_version_id,),
        ).fetchone()
        _assert_installable(artifact)
        existing = conn.execute(
            """
            select * from skill_square.install_intents
            where created_by_app_user_id = %s and artifact_version_id = %s
              and requested_agent_client_id = %s and idempotency_key_hash = %s
            """,
            (identity.id, artifact["artifact_db_id"], settings.client_id, idem_hash),
        ).fetchone()
        if existing:
            return _intent_response(existing)
        intent_id = _public_id("inti")
        token = _derived_token("intent", intent_id)
        expires_at = _now() + INTENT_TTL
        row = conn.execute(
            """
            insert into skill_square.install_intents
              (id, intent_token_hash, idempotency_key_hash, created_by_app_user_id,
               artifact_version_id, requested_agent_client_id, square_return_path, expires_at)
            values (%s, %s, %s, %s, %s, %s, %s, %s)
            returning *
            """,
            (
                intent_id,
                _hash(token),
                idem_hash,
                identity.id,
                artifact["artifact_db_id"],
                settings.client_id,
                return_path,
                expires_at,
            ),
        ).fetchone()
        _audit(
            conn,
            "install_intent.created",
            actor_type="square_user",
            actor_id=identity.public_id,
            client_id=settings.client_id,
            skill_id=artifact["skill_public_id"],
            artifact_version_id=artifact["artifact_version_public_id"],
            intent_id=intent_id,
        )
        conn.commit()
    return _intent_response(row)


def _client_jwk(kid: str) -> dict:
    settings = integration_settings()
    response = httpx.get(
        settings.client_jwks_uri,
        timeout=5,
        headers={"Accept": "application/json"},
        trust_env=False,
    )
    response.raise_for_status()
    matches = [
        item
        for item in response.json().get("keys", [])
        if item.get("kid") == kid and item.get("alg") == "RS256" and item.get("use") == "sig"
    ]
    if len(matches) != 1:
        raise IntegrationProblem(401, "invalid_client_assertion", "Client Assertion kid 不受信任")
    return matches[0]


def _verify_client_assertion(assertion: str, client_id: str) -> dict:
    settings = integration_settings()
    try:
        header = jwt.get_unverified_header(assertion)
    except jwt.PyJWTError as exc:
        raise IntegrationProblem(401, "invalid_client_assertion", "Client Assertion 无效") from exc
    if header.get("alg") != "RS256" or not header.get("kid"):
        raise IntegrationProblem(401, "invalid_client_assertion", "Client Assertion 签名头无效")
    try:
        claims = jwt.decode(
            assertion,
            RSAAlgorithm.from_jwk(_client_jwk(str(header["kid"]))),
            algorithms=["RS256"],
            audience=settings.token_audience,
            leeway=30,
            options={"require": ["iss", "sub", "aud", "iat", "exp", "jti"]},
        )
    except IntegrationProblem:
        raise
    except (jwt.PyJWTError, httpx.HTTPError, ValueError) as exc:
        raise IntegrationProblem(401, "invalid_client_assertion", "Client Assertion 校验失败") from exc
    if claims.get("iss") != client_id or claims.get("sub") != client_id or client_id != settings.client_id:
        raise IntegrationProblem(401, "invalid_client_assertion", "Client Assertion 主体无效")
    if not isinstance(claims.get("aud"), str) or claims["aud"] != settings.token_audience:
        raise IntegrationProblem(401, "invalid_client_assertion", "Client Assertion audience 无效")
    if int(claims["exp"]) - int(claims["iat"]) > 60 or len(str(claims["jti"])) > 200:
        raise IntegrationProblem(401, "invalid_client_assertion", "Client Assertion 有效期无效")
    return claims


@router.post("/api/v1/integration/token")
async def integration_token(request: Request) -> JSONResponse:
    form = await request.form()
    names = ("grant_type", "client_id", "scope", "client_assertion_type", "client_assertion")
    if any(len(form.getlist(name)) != 1 for name in names):
        raise IntegrationProblem(400, "invalid_request", "机器 Token 请求参数缺失或重复")
    if str(form["grant_type"]) != "client_credentials":
        raise IntegrationProblem(400, "invalid_request", "只支持 client_credentials")
    if str(form["client_assertion_type"]) != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer":
        raise IntegrationProblem(401, "invalid_client", "client_assertion_type 无效")
    client_id = str(form["client_id"])
    requested = frozenset(part for part in str(form["scope"]).split() if part)
    if not requested or not requested.issubset(ALLOWED_SCOPES):
        raise IntegrationProblem(403, "insufficient_scope", "请求了未登记的机器权限")
    claims = _verify_client_assertion(str(form["client_assertion"]), client_id)
    raw_token = secrets.token_urlsafe(32)
    expires_at = _now() + SERVICE_TOKEN_TTL
    try:
        with connection() as conn:
            conn.execute("delete from skill_square.integration_assertion_jtis where expires_at <= now()")
            conn.execute("delete from skill_square.integration_access_tokens where expires_at <= now()")
            conn.execute(
                """
                insert into skill_square.integration_assertion_jtis (client_id, jti_hash, expires_at)
                values (%s, %s, to_timestamp(%s))
                """,
                (client_id, _hash(str(claims["jti"])), int(claims["exp"]) + 30),
            )
            conn.execute(
                """
                insert into skill_square.integration_access_tokens
                  (token_hash, client_id, scopes, expires_at)
                values (%s, %s, %s, %s)
                """,
                (_hash(raw_token), client_id, " ".join(sorted(requested)), expires_at),
            )
            _audit(conn, "machine_token.issued", actor_type="machine", client_id=client_id)
            conn.commit()
    except UniqueViolation as exc:
        raise IntegrationProblem(401, "invalid_client_assertion", "Client Assertion 已使用") from exc
    return JSONResponse(
        {
            "access_token": raw_token,
            "token_type": "Bearer",
            "expires_in": int(SERVICE_TOKEN_TTL.total_seconds()),
            "scope": " ".join(sorted(requested)),
        },
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )


def require_machine_scopes(*required: str) -> Callable:
    def dependency(authorization: Annotated[str | None, Header()] = None) -> MachineContext:
        prefix = "Bearer "
        if not authorization or not authorization.startswith(prefix):
            raise IntegrationProblem(401, "invalid_client", "缺少 Agent Service Token")
        raw = authorization[len(prefix) :].strip()
        if not raw or len(raw) > 256:
            raise IntegrationProblem(401, "invalid_client", "Agent Service Token 无效")
        with connection() as conn:
            row = conn.execute(
                """
                select client_id, scopes from skill_square.integration_access_tokens
                where token_hash = %s and revoked_at is null and expires_at > now()
                """,
                (_hash(raw),),
            ).fetchone()
        if not row:
            raise IntegrationProblem(401, "invalid_client", "Agent Service Token 已失效")
        scopes = frozenset(str(row["scopes"]).split())
        if not set(required).issubset(scopes):
            raise IntegrationProblem(403, "insufficient_scope", "Agent Service Token 权限不足")
        return MachineContext(str(row["client_id"]), scopes)

    return dependency


def _profile_document(value: Any) -> dict[str, Any] | None:
    if value is None:
        return None
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except json.JSONDecodeError as exc:
            raise IntegrationProblem(
                409,
                "install_intent_changed",
                "Execution Profile 不是有效 JSON",
            ) from exc
    if not isinstance(value, dict):
        raise IntegrationProblem(409, "install_intent_changed", "Execution Profile 格式无效")
    return value


def _validate_profile_document(
    profile: dict[str, Any] | None,
    *,
    execution_policy: str,
    profile_id: str | None,
    profile_digest: str | None,
    artifact_version_id: str,
    artifact_digest: str,
) -> dict[str, Any] | None:
    if execution_policy != "sandboxed_allowed":
        if profile is not None or profile_id is not None or profile_digest is not None:
            raise IntegrationProblem(
                409,
                "install_intent_changed",
                "非执行版本意外携带 Execution Profile",
            )
        return None
    if not profile or not profile_id or not profile_digest:
        raise IntegrationProblem(
            409,
            "install_intent_changed",
            "已批准脚本缺少完整 Execution Profile",
        )
    digest_value = profile_digest.removeprefix("sha256:")
    if not re.fullmatch(r"[0-9a-f]{64}", digest_value):
        raise IntegrationProblem(409, "install_intent_changed", "Execution Profile 摘要格式无效")
    calculated_digest = hashlib.sha256(canonical_json_bytes(profile)).hexdigest()
    if not hmac.compare_digest(calculated_digest, digest_value):
        raise IntegrationProblem(409, "install_intent_changed", "Execution Profile 摘要校验失败")
    if (
        profile.get("schema_version") != "skill_execution_profile.v2"
        or profile.get("profile_id") != profile_id
        or profile.get("artifact_version_id") != artifact_version_id
        or profile.get("artifact_digest") != artifact_digest
        or not isinstance(profile.get("entrypoints"), list)
        or not profile["entrypoints"]
        or not isinstance(profile.get("runtime_image"), dict)
        or not isinstance(profile.get("capabilities"), dict)
    ):
        raise IntegrationProblem(409, "install_intent_changed", "Execution Profile 绑定或结构校验失败")
    for entrypoint in profile["entrypoints"]:
        if (
            not isinstance(entrypoint, dict)
            or not entrypoint.get("id")
            or not entrypoint.get("source_path")
            or not re.fullmatch(r"[0-9a-f]{64}", str(entrypoint.get("source_sha256") or ""))
            or not entrypoint.get("language_runtime")
            or not isinstance(entrypoint.get("adapter"), dict)
            or not _DIGEST_RE.fullmatch(str(entrypoint["adapter"].get("digest") or ""))
            or not isinstance(entrypoint.get("input_schema"), dict)
            or not isinstance(entrypoint.get("output_schema"), dict)
        ):
            raise IntegrationProblem(409, "install_intent_changed", "Execution Profile 入口定义无效")
    if (
        not profile["runtime_image"].get("id")
        or not _DIGEST_RE.fullmatch(str(profile["runtime_image"].get("digest") or ""))
        or not _DIGEST_RE.fullmatch(str(profile.get("environment_digest") or ""))
    ):
        raise IntegrationProblem(409, "install_intent_changed", "Execution Profile 运行环境无效")
    return profile


def _validated_execution_profile(row) -> dict[str, Any] | None:
    profile = _profile_document(row.get("execution_profile"))
    profile_digest = (
        _digest_label(row["execution_profile_digest"])
        if row.get("execution_profile_digest")
        else None
    )
    row_digest = row.get("execution_profile_row_digest")
    if row_digest and profile_digest != _digest_label(row_digest):
        raise IntegrationProblem(409, "install_intent_changed", "Execution Profile 索引摘要不一致")
    if row.get("execution_profile_status") not in {None, "active"}:
        raise IntegrationProblem(410, "artifact_revoked", "Execution Profile 已撤销")
    return _validate_profile_document(
        profile,
        execution_policy=row["execution_policy"],
        profile_id=row.get("execution_profile_id"),
        profile_digest=profile_digest,
        artifact_version_id=row["artifact_version_public_id"],
        artifact_digest=_digest_label(row["published_artifact_sha256"]),
    )


def _frozen_payload(row, execution_profile: dict[str, Any] | None = None) -> dict:
    return {
        "skill_id": row["skill_public_id"],
        "artifact_version_id": row["artifact_version_public_id"],
        "published_artifact_digest": _digest_label(row["published_artifact_sha256"]),
        "normalized_manifest_digest": _digest_label(row["normalized_manifest_sha256"]),
        "runtime_policy": row["runtime_policy"],
        "install_policy": row["install_policy"],
        "content_mode": row["content_mode"],
        "execution_policy": row["execution_policy"],
        "execution_profile_id": row.get("execution_profile_id"),
        "execution_profile_digest": (
            _digest_label(row["execution_profile_digest"])
            if row.get("execution_profile_digest")
            else None
        ),
        "execution_profile": execution_profile,
        "requested_capabilities_digest": _digest_label(row["requested_capabilities_sha256"]),
    }


def _resolution_response(intent) -> dict:
    manifest = intent["frozen_manifest"] or {}
    execution_profile = _validate_profile_document(
        _profile_document(intent.get("frozen_execution_profile")),
        execution_policy=intent["frozen_execution_policy"],
        profile_id=intent["frozen_execution_profile_id"],
        profile_digest=intent["frozen_execution_profile_digest"],
        artifact_version_id=intent["frozen_artifact_version_id"],
        artifact_digest=intent["frozen_published_artifact_digest"],
    )
    return {
        "resolution_id": intent["resolution_id"],
        "status": intent["status"],
        "bound_agent_client_id": intent["bound_agent_client_id"],
        "skill_id": intent["frozen_skill_id"],
        "artifact_version_id": intent["frozen_artifact_version_id"],
        "published_artifact_digest": intent["frozen_published_artifact_digest"],
        "normalized_manifest_digest": intent["frozen_normalized_manifest_digest"],
        "runtime_policy": intent["frozen_runtime_policy"],
        "install_policy": intent["frozen_install_policy"],
        "content_mode": intent["frozen_content_mode"],
        "execution_policy": intent["frozen_execution_policy"],
        "execution_profile_id": intent["frozen_execution_profile_id"],
        "execution_profile_digest": intent["frozen_execution_profile_digest"],
        "execution_profile": execution_profile,
        "requested_capabilities_digest": intent["frozen_requested_capabilities_digest"],
        "resolution_payload_digest": intent["resolution_payload_digest"],
        "expires_at": intent["expires_at"],
        "return_url": f"{integration_settings().web_origin}{intent['square_return_path']}",
        "skill": {
            "skill_id": intent["frozen_skill_id"],
            "display_name": intent["skill_display_name"],
            "version": intent["skill_version"],
            "author": intent["publisher_name"],
            "license": intent["skill_license"],
        },
        "artifact": {
            "artifact_version_id": intent["frozen_artifact_version_id"],
            "size_bytes": intent["artifact_size_bytes"],
            "published_artifact_digest": intent["frozen_published_artifact_digest"],
            "normalized_manifest_digest": intent["frozen_normalized_manifest_digest"],
        },
        "declared_tool_hints": manifest.get("declared_tool_hints", []),
        "requested_capabilities": manifest.get("requested_capabilities", {}),
        "manifest": manifest,
    }


def _resolved_intent(conn, resolution_id: str):
    return conn.execute(
        """
        select i.*, s.display_name as skill_display_name, s.license as skill_license,
               v.version as skill_version, v.artifact_size_bytes,
               u.display_name as publisher_name
        from skill_square.install_intents i
        join skill_square.skill_artifact_versions v on v.id = i.artifact_version_id
        join skill_square.skills s on s.id = v.skill_id
        join skill_square.app_users u on u.id = s.publisher_id
        where i.resolution_id = %s
        """,
        (resolution_id,),
    ).fetchone()


@router.post("/api/v1/integration/install-intents/resolve")
def resolve_install_intent(
    payload: dict,
    machine: Annotated[MachineContext, Depends(require_machine_scopes("install_intent:resolve"))],
) -> dict:
    if set(payload) != {"intent_token"} or not isinstance(payload.get("intent_token"), str):
        raise IntegrationProblem(400, "invalid_request", "Resolve 请求字段无效")
    token = payload["intent_token"]
    if not 20 <= len(token) <= 256:
        raise IntegrationProblem(404, "install_intent_not_found", "InstallIntent 不存在")
    with connection() as conn:
        row = conn.execute(
            """
            select i.*, v.public_id as artifact_version_public_id, v.version,
                   v.published_artifact_sha256, v.normalized_manifest_sha256,
                   v.requested_capabilities_sha256, v.artifact_size_bytes,
                   v.normalized_manifest, v.runtime_policy,
                   v.install_policy, v.content_mode, v.execution_policy,
                   v.execution_profile_id, v.execution_profile_digest,
                   ep.profile as execution_profile,
                   ep.profile_sha256 as execution_profile_row_digest,
                   ep.status as execution_profile_status,
                   v.distribution_status,
                   v.revocation_status, s.public_id as skill_public_id,
                   s.display_name as skill_display_name, s.license as skill_license,
                   u.display_name as publisher_name
            from skill_square.install_intents i
            join skill_square.skill_artifact_versions v on v.id = i.artifact_version_id
            join skill_square.skills s on s.id = v.skill_id
            join skill_square.app_users u on u.id = s.publisher_id
            left join skill_square.skill_execution_profiles ep
              on ep.artifact_version_id = v.id
             and ep.public_id = v.execution_profile_id
            where i.intent_token_hash = %s for update of i
            """,
            (_hash(token),),
        ).fetchone()
        if not row:
            raise IntegrationProblem(404, "install_intent_not_found", "InstallIntent 不存在")
        if row["expires_at"] <= _now():
            if row["status"] in {"created", "resolved"}:
                conn.execute("update skill_square.install_intents set status = 'expired' where id = %s", (row["id"],))
                conn.commit()
            raise IntegrationProblem(410, "install_intent_expired", "InstallIntent 已过期")
        if row["status"] == "consumed":
            raise IntegrationProblem(409, "install_intent_consumed", "InstallIntent 已消费")
        if row["status"] in {"cancelled", "expired", "revoked"}:
            raise IntegrationProblem(410, "install_intent_expired", "InstallIntent 不再有效")
        if row["requested_agent_client_id"] != machine.client_id:
            raise IntegrationProblem(409, "install_intent_bound", "InstallIntent 不属于当前 Agent Client")
        _assert_installable(row)
        if row["status"] == "resolved":
            if row["bound_agent_client_id"] != machine.client_id:
                raise IntegrationProblem(409, "install_intent_bound", "InstallIntent 已绑定其他 Agent Client")
            return _resolution_response(row)
        execution_profile = _validated_execution_profile(row)
        frozen = _frozen_payload(row, execution_profile)
        resolution_id = _public_id("res")
        resolution_digest = _digest_label(hashlib.sha256(canonical_json_bytes(frozen)).hexdigest())
        conn.execute(
            """
            update skill_square.install_intents
            set status = 'resolved', bound_agent_client_id = %s, resolution_id = %s,
                frozen_skill_id = %s, frozen_artifact_version_id = %s,
                frozen_published_artifact_digest = %s, frozen_normalized_manifest_digest = %s,
                frozen_runtime_policy = %s, frozen_install_policy = %s,
                frozen_content_mode = %s, frozen_execution_policy = %s,
                frozen_execution_profile_id = %s, frozen_execution_profile_digest = %s,
                frozen_execution_profile = %s::jsonb,
                frozen_requested_capabilities_digest = %s,
                resolution_payload_digest = %s, frozen_manifest = %s::jsonb, resolved_at = now()
            where id = %s
            """,
            (
                machine.client_id,
                resolution_id,
                frozen["skill_id"],
                frozen["artifact_version_id"],
                frozen["published_artifact_digest"],
                frozen["normalized_manifest_digest"],
                frozen["runtime_policy"],
                frozen["install_policy"],
                frozen["content_mode"],
                frozen["execution_policy"],
                frozen["execution_profile_id"],
                frozen["execution_profile_digest"],
                json.dumps(frozen["execution_profile"], ensure_ascii=False)
                if frozen["execution_profile"] is not None
                else None,
                frozen["requested_capabilities_digest"],
                resolution_digest,
                json.dumps(row["normalized_manifest"], ensure_ascii=False),
                row["id"],
            ),
        )
        _audit(
            conn,
            "install_intent.resolved",
            actor_type="machine",
            client_id=machine.client_id,
            skill_id=frozen["skill_id"],
            artifact_version_id=frozen["artifact_version_id"],
            intent_id=row["id"],
            resolution_id=resolution_id,
        )
        conn.commit()
        resolved = _resolved_intent(conn, resolution_id)
    return _resolution_response(resolved)


@router.post("/api/v1/integration/install-intents/{resolution_id}/consume")
def consume_install_intent(
    resolution_id: str,
    payload: ConsumeRequest,
    machine: Annotated[MachineContext, Depends(require_machine_scopes("install_intent:consume"))],
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
) -> dict:
    idem_hash = _idempotency_hash(idempotency_key)
    with connection() as conn:
        row = conn.execute(
            """
            select i.*, v.public_id as current_artifact_version_id,
                   v.public_id as artifact_version_public_id,
                   v.published_artifact_sha256, v.normalized_manifest_sha256,
                   v.requested_capabilities_sha256, v.runtime_policy,
                   v.install_policy, v.content_mode, v.execution_policy,
                   v.execution_profile_id, v.execution_profile_digest,
                   ep.profile as execution_profile,
                   ep.profile_sha256 as execution_profile_row_digest,
                   ep.status as execution_profile_status,
                   v.distribution_status, v.revocation_status
            from skill_square.install_intents i
            join skill_square.skill_artifact_versions v on v.id = i.artifact_version_id
            left join skill_square.skill_execution_profiles ep
              on ep.artifact_version_id = v.id
             and ep.public_id = v.execution_profile_id
            where i.resolution_id = %s for update of i
            """,
            (resolution_id,),
        ).fetchone()
        if not row:
            raise IntegrationProblem(404, "install_intent_not_found", "Resolution 不存在")
        if row["bound_agent_client_id"] != machine.client_id:
            raise IntegrationProblem(409, "install_intent_bound", "Resolution 已绑定其他 Agent Client")
        if row["status"] == "consumed":
            if row["consume_idempotency_key_hash"] != idem_hash:
                raise IntegrationProblem(409, "install_intent_consumed", "InstallIntent 已使用其他幂等键消费")
            return _consume_response(row)
        if row["expires_at"] <= _now():
            conn.execute("update skill_square.install_intents set status = 'expired' where id = %s", (row["id"],))
            conn.commit()
            raise IntegrationProblem(410, "install_intent_expired", "InstallIntent 已过期")
        if row["status"] != "resolved":
            raise IntegrationProblem(409, "install_intent_changed", "InstallIntent 状态已变化")
        current_execution_profile = _validated_execution_profile(row)
        current = {
            "artifact": row["current_artifact_version_id"],
            "published": _digest_label(row["published_artifact_sha256"]),
            "manifest": _digest_label(row["normalized_manifest_sha256"]),
            "capabilities": _digest_label(row["requested_capabilities_sha256"]),
            "policy": row["runtime_policy"],
            "install_policy": row["install_policy"],
            "content_mode": row["content_mode"],
            "execution_policy": row["execution_policy"],
            "execution_profile_id": row["execution_profile_id"],
            "execution_profile_digest": (
                _digest_label(row["execution_profile_digest"])
                if row["execution_profile_digest"]
                else None
            ),
            "execution_profile": current_execution_profile,
        }
        expected = {
            "artifact": row["frozen_artifact_version_id"],
            "published": row["frozen_published_artifact_digest"],
            "manifest": row["frozen_normalized_manifest_digest"],
            "capabilities": row["frozen_requested_capabilities_digest"],
            "policy": row["frozen_runtime_policy"],
            "install_policy": row["frozen_install_policy"],
            "content_mode": row["frozen_content_mode"],
            "execution_policy": row["frozen_execution_policy"],
            "execution_profile_id": row["frozen_execution_profile_id"],
            "execution_profile_digest": row["frozen_execution_profile_digest"],
            "execution_profile": _profile_document(row["frozen_execution_profile"]),
        }
        if row["distribution_status"] != "published" or row["revocation_status"] != "active":
            conn.execute("update skill_square.install_intents set status = 'revoked', revoked_at = now() where id = %s", (row["id"],))
            conn.commit()
            raise IntegrationProblem(410, "artifact_revoked", "Artifact 已安全撤销")
        if current != expected:
            raise IntegrationProblem(409, "install_intent_changed", "Resolve 后的冻结对象已变化")
        conn.execute(
            """
            update skill_square.install_intents
            set status = 'consumed', consume_idempotency_key_hash = %s,
                consent_confirmed_at = %s, agent_policy_revision = %s, consumed_at = now()
            where id = %s
            """,
            (idem_hash, payload.consent_confirmed_at, payload.agent_policy_revision, row["id"]),
        )
        _audit(
            conn,
            "install_intent.consumed",
            actor_type="machine",
            client_id=machine.client_id,
            skill_id=row["frozen_skill_id"],
            artifact_version_id=row["frozen_artifact_version_id"],
            intent_id=row["id"],
            resolution_id=resolution_id,
        )
        conn.commit()
        consumed = conn.execute("select * from skill_square.install_intents where id = %s", (row["id"],)).fetchone()
    return _consume_response(consumed)


def _consume_response(row) -> dict:
    execution_profile = _validate_profile_document(
        _profile_document(row.get("frozen_execution_profile")),
        execution_policy=row["frozen_execution_policy"],
        profile_id=row["frozen_execution_profile_id"],
        profile_digest=row["frozen_execution_profile_digest"],
        artifact_version_id=row["frozen_artifact_version_id"],
        artifact_digest=row["frozen_published_artifact_digest"],
    )
    return {
        "intent_id": row["id"],
        "resolution_id": row["resolution_id"],
        "status": "consumed",
        "skill_id": row["frozen_skill_id"],
        "artifact_version_id": row["frozen_artifact_version_id"],
        "published_artifact_digest": row["frozen_published_artifact_digest"],
        "normalized_manifest_digest": row["frozen_normalized_manifest_digest"],
        "runtime_policy": row["frozen_runtime_policy"],
        "install_policy": row["frozen_install_policy"],
        "content_mode": row["frozen_content_mode"],
        "execution_policy": row["frozen_execution_policy"],
        "execution_profile_id": row["frozen_execution_profile_id"],
        "execution_profile_digest": row["frozen_execution_profile_digest"],
        "execution_profile": execution_profile,
        "requested_capabilities_digest": row["frozen_requested_capabilities_digest"],
        "resolution_payload_digest": row["resolution_payload_digest"],
        "manifest": row["frozen_manifest"] or {},
    }


def _grant_response(row) -> dict:
    ticket = _derived_token("download", row["id"])
    settings = integration_settings()
    return {
        "download_grant_id": row["id"],
        "resolution_id": row["resolution_id"],
        "artifact_version_id": row["artifact_version_public_id"],
        "published_artifact_digest": row["published_artifact_digest"],
        "url": f"{settings.api_origin}/api/v1/integration/artifacts/{row['artifact_version_public_id']}/download?ticket={ticket}",
        "expires_at": row["expires_at"],
    }


@router.post("/api/v1/integration/install-resolutions/{resolution_id}/download-grants", status_code=201)
def create_download_grant(
    resolution_id: str,
    payload: DownloadGrantRequest,
    machine: Annotated[MachineContext, Depends(require_machine_scopes("artifact:read"))],
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
) -> dict:
    idem_hash = _idempotency_hash(idempotency_key)
    with connection() as conn:
        intent = conn.execute(
            """
            select i.*, v.id as artifact_db_id, v.public_id as artifact_version_public_id
            from skill_square.install_intents i
            join skill_square.skill_artifact_versions v on v.id = i.artifact_version_id
            where i.resolution_id = %s for update of i
            """,
            (resolution_id,),
        ).fetchone()
        if not intent:
            raise IntegrationProblem(404, "install_intent_not_found", "Resolution 不存在")
        if intent["bound_agent_client_id"] != machine.client_id or intent["status"] != "consumed":
            raise IntegrationProblem(403, "artifact_not_installable", "Resolution 尚未授权下载")
        if not intent["consumed_at"] or intent["consumed_at"] + DOWNLOAD_RECOVERY_TTL <= _now():
            raise IntegrationProblem(410, "download_recovery_expired", "Artifact 下载恢复窗口已结束")
        if (
            payload.artifact_version_id != intent["frozen_artifact_version_id"]
            or payload.published_artifact_digest != intent["frozen_published_artifact_digest"]
        ):
            raise IntegrationProblem(409, "install_intent_changed", "下载对象与冻结确认对象不一致")
        existing = conn.execute(
            """
            select g.*, v.public_id as artifact_version_public_id
            from skill_square.download_grants g
            join skill_square.skill_artifact_versions v on v.id = g.artifact_version_id
            where g.resolution_id = %s and g.client_id = %s and g.idempotency_key_hash = %s
            """,
            (resolution_id, machine.client_id, idem_hash),
        ).fetchone()
        if existing and existing["expires_at"] > _now():
            return _grant_response(existing)
        if existing:
            conn.execute("delete from skill_square.download_grants where id = %s", (existing["id"],))
        grant_id = _public_id("dgr")
        ticket = _derived_token("download", grant_id)
        row = conn.execute(
            """
            insert into skill_square.download_grants
              (id, resolution_id, client_id, artifact_version_id, published_artifact_digest,
               ticket_hash, idempotency_key_hash, expires_at)
            values (%s, %s, %s, %s, %s, %s, %s, %s)
            returning *, %s as artifact_version_public_id
            """,
            (
                grant_id,
                resolution_id,
                machine.client_id,
                intent["artifact_db_id"],
                payload.published_artifact_digest,
                _hash(ticket),
                idem_hash,
                _now() + DOWNLOAD_GRANT_TTL,
                intent["artifact_version_public_id"],
            ),
        ).fetchone()
        _audit(
            conn,
            "download_grant.created",
            actor_type="machine",
            client_id=machine.client_id,
            skill_id=intent["frozen_skill_id"],
            artifact_version_id=intent["frozen_artifact_version_id"],
            intent_id=intent["id"],
            resolution_id=resolution_id,
        )
        conn.commit()
    return _grant_response(row)


@router.get("/api/v1/integration/artifacts/{artifact_version_id}/download")
def download_integration_artifact(artifact_version_id: str, ticket: str) -> StreamingResponse:
    if not 20 <= len(ticket) <= 256:
        raise IntegrationProblem(401, "invalid_client", "Download Grant 无效")
    with connection() as conn:
        row = conn.execute(
            """
            select g.*, v.public_id as artifact_version_public_id, v.published_artifact_path,
                   v.published_storage_provider, v.published_bucket, v.published_object_key,
                   v.published_version_id, v.published_artifact_sha256, v.artifact_size_bytes,
                   v.distribution_status, v.revocation_status
            from skill_square.download_grants g
            join skill_square.skill_artifact_versions v on v.id = g.artifact_version_id
            where g.ticket_hash = %s and g.expires_at > now()
            """,
            (_hash(ticket),),
        ).fetchone()
        if not row or row["artifact_version_public_id"] != artifact_version_id:
            raise IntegrationProblem(401, "invalid_client", "Download Grant 无效或已过期")
        if row["distribution_status"] != "published" or row["revocation_status"] != "active":
            raise IntegrationProblem(410, "artifact_revoked", "Artifact 已安全撤销")
        try:
            content = _object_store().read_bytes(
                object_ref_from_row(
                    dict(row),
                    prefix="published",
                    legacy_field="published_artifact_path",
                    digest_field="published_artifact_sha256",
                    size_field="artifact_size_bytes",
                ),
            )
        except ObjectStorageError as exc:
            raise IntegrationProblem(503, "artifact_digest_mismatch", "Artifact 存储或摘要校验失败") from exc
        actual = hashlib.sha256(content).hexdigest()
        if _digest_label(actual) != row["published_artifact_digest"]:
            raise IntegrationProblem(500, "artifact_digest_mismatch", "Artifact 摘要校验失败")
        conn.execute(
            """
            update skill_square.download_grants
            set last_downloaded_at = now(), download_count = download_count + 1
            where id = %s
            """,
            (row["id"],),
        )
        conn.commit()
    digest = base64.b64encode(bytes.fromhex(actual)).decode("ascii")
    return StreamingResponse(
        BytesIO(content),
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="{artifact_version_id}.zip"',
            "Content-Length": str(len(content)),
            "Cache-Control": "no-store",
            "Pragma": "no-cache",
            "Content-Digest": f"sha-256=:{digest}:",
            "ETag": f'"sha256-{actual}"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.post("/api/v1/integration/install-intents/{resolution_id}/cancel")
def cancel_install_intent(
    resolution_id: str,
    payload: CancelRequest,
    machine: Annotated[MachineContext, Depends(require_machine_scopes("install_intent:cancel"))],
) -> dict:
    with connection() as conn:
        row = conn.execute(
            "select * from skill_square.install_intents where resolution_id = %s for update",
            (resolution_id,),
        ).fetchone()
        if not row:
            raise IntegrationProblem(404, "install_intent_not_found", "Resolution 不存在")
        if row["bound_agent_client_id"] != machine.client_id:
            raise IntegrationProblem(409, "install_intent_bound", "Resolution 已绑定其他 Agent Client")
        if row["status"] == "consumed":
            raise IntegrationProblem(409, "install_intent_consumed", "已消费的 InstallIntent 不能取消")
        if row["status"] != "cancelled":
            conn.execute(
                "update skill_square.install_intents set status = 'cancelled', cancelled_at = now() where id = %s",
                (row["id"],),
            )
            _audit(
                conn,
                "install_intent.cancelled",
                actor_type="machine",
                client_id=machine.client_id,
                skill_id=row["frozen_skill_id"],
                artifact_version_id=row["frozen_artifact_version_id"],
                intent_id=row["id"],
                resolution_id=resolution_id,
                reason_code=payload.reason,
            )
            conn.commit()
    return {"resolution_id": resolution_id, "status": "cancelled"}


@router.post("/api/v1/integration/security/dynamic-analysis/claim")
def claim_dynamic_analysis(
    machine: Annotated[
        MachineContext,
        Depends(require_machine_scopes("dynamic_analysis:claim")),
    ],
) -> dict:
    with connection() as conn:
        with conn.transaction():
            row = conn.execute(
                """
                select d.*, s.public_id as submission_public_id
                from skill_square.security_dynamic_analysis_requests d
                join skill_square.submissions s on s.id = d.submission_id
                where (
                  d.status = 'requested'
                  or (d.status = 'running' and d.lease_expires_at <= now())
                )
                order by d.created_at, d.id
                for update of d skip locked
                limit 1
                """
            ).fetchone()
            if not row:
                return {"status": "idle"}
            claimed = conn.execute(
                """
                update skill_square.security_dynamic_analysis_requests
                set status = 'running', claimed_by_client_id = %s,
                    attempts = attempts + 1,
                    started_at = coalesce(started_at, now()),
                    lease_expires_at = now() + interval '10 minutes',
                    failure_code = null, failure_message = null
                where id = %s
                returning *
                """,
                (machine.client_id, row["id"]),
            ).fetchone()
            _audit(
                conn,
                "dynamic_analysis.claimed",
                actor_type="machine",
                client_id=machine.client_id,
            )
    settings = integration_settings()
    return {
        "status": "claimed",
        "request_id": claimed["public_id"],
        "submission_id": row["submission_public_id"],
        "artifact_digest": _digest_label(claimed["artifact_sha256"]),
        "artifact_url": (
            f"{settings.api_origin}/api/v1/integration/security/"
            f"dynamic-analysis/{claimed['public_id']}/artifact"
        ),
        "required_isolation": claimed["required_isolation"],
        "runner": "opensandbox",
        "execution_contract": {
            "network": "deny",
            "secrets": "deny",
            "host_mounts": "deny",
            "entrypoint": "scanner-owned",
            "copy_mode": "copy-in-copy-out",
        },
        "lease_expires_at": claimed["lease_expires_at"],
    }


@router.get("/api/v1/integration/security/dynamic-analysis/{request_id}/artifact")
def download_dynamic_analysis_artifact(
    request_id: str,
    machine: Annotated[
        MachineContext,
        Depends(require_machine_scopes("dynamic_analysis:claim")),
    ],
) -> StreamingResponse:
    with connection() as conn:
        row = conn.execute(
            """
            select d.public_id, d.artifact_sha256, d.status, d.claimed_by_client_id,
                   d.lease_expires_at, s.archive_path, s.archive_storage_provider,
                   s.archive_bucket, s.archive_object_key, s.archive_version_id,
                   s.file_size_bytes
            from skill_square.security_dynamic_analysis_requests d
            join skill_square.submissions s on s.id = d.submission_id
            where d.public_id = %s
            """,
            (request_id,),
        ).fetchone()
    if (
        not row
        or row["status"] != "running"
        or row["claimed_by_client_id"] != machine.client_id
        or not row["lease_expires_at"]
        or row["lease_expires_at"] <= _now()
    ):
        raise IntegrationProblem(404, "dynamic_analysis_not_claimed", "动态分析任务不存在或租约已失效")
    try:
        content = _object_store().read_bytes(
            object_ref_from_row(
                dict(row),
                prefix="archive",
                legacy_field="archive_path",
                digest_field="artifact_sha256",
                size_field="file_size_bytes",
            ),
            expected_sha256=row["artifact_sha256"],
        )
    except ObjectStorageError as exc:
        raise IntegrationProblem(503, "artifact_digest_mismatch", "动态分析制品读取失败") from exc
    digest = base64.b64encode(bytes.fromhex(row["artifact_sha256"])).decode("ascii")
    return StreamingResponse(
        BytesIO(content),
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="{request_id}.zip"',
            "Content-Length": str(len(content)),
            "Cache-Control": "no-store",
            "Pragma": "no-cache",
            "Content-Digest": f"sha-256=:{digest}:",
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.post("/api/v1/integration/security/dynamic-analysis/{request_id}/complete")
def complete_dynamic_analysis(
    request_id: str,
    payload: DynamicAnalysisCompleteRequest,
    machine: Annotated[
        MachineContext,
        Depends(require_machine_scopes("dynamic_analysis:complete")),
    ],
) -> dict:
    encoded_summary = json.dumps(
        payload.result_summary,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    if len(encoded_summary.encode("utf-8")) > 64 * 1024:
        raise IntegrationProblem(422, "dynamic_analysis_result_too_large", "动态分析摘要不能超过 64 KiB")
    with connection() as conn:
        with conn.transaction():
            row = conn.execute(
                """
                select *
                from skill_square.security_dynamic_analysis_requests
                where public_id = %s for update
                """,
                (request_id,),
            ).fetchone()
            if (
                not row
                or row["status"] != "running"
                or row["claimed_by_client_id"] != machine.client_id
            ):
                raise IntegrationProblem(409, "dynamic_analysis_not_claimed", "动态分析任务未由当前 Agent 领取")
            if payload.artifact_digest != _digest_label(row["artifact_sha256"]):
                raise IntegrationProblem(409, "artifact_digest_mismatch", "动态分析结果不属于冻结制品")
            if row["required_isolation"] == "microvm_class" and payload.effective_isolation != "microvm_class":
                raise IntegrationProblem(409, "isolation_downgrade", "动态分析运行时发生隔离等级降级")
            final_status = payload.status
            failure_code = payload.failure_code
            failure_message = payload.failure_message
            if final_status == "failed" and not failure_code:
                raise IntegrationProblem(422, "failure_code_required", "失败结果必须提供 failure_code")
            updated = conn.execute(
                """
                update skill_square.security_dynamic_analysis_requests
                set status = %s, result_summary = %s::jsonb,
                    failure_code = %s, failure_message = %s,
                    lease_expires_at = null, completed_at = now()
                where id = %s
                returning *
                """,
                (
                    final_status,
                    encoded_summary,
                    failure_code,
                    failure_message,
                    row["id"],
                ),
            ).fetchone()
            _audit(
                conn,
                "dynamic_analysis.completed" if final_status == "completed" else "dynamic_analysis.failed",
                actor_type="machine",
                client_id=machine.client_id,
            )
    return {
        "request_id": updated["public_id"],
        "status": updated["status"],
        "artifact_digest": _digest_label(updated["artifact_sha256"]),
        "completed_at": updated["completed_at"],
    }
