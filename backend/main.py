import json
import hashlib
import base64
import logging
import mimetypes
import os
import re
import secrets
import time
from io import BytesIO
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Any, Literal

from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from psycopg.errors import UniqueViolation
from pydantic import BaseModel, ConfigDict, Field, HttpUrl
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from backend.archive import (
    MAX_ARCHIVE_BYTES,
    build_execution_profile,
    build_normalized_manifest,
    canonical_json_bytes,
    inspect_zip,
)
from backend.catalog import router as catalog_router
from backend.collections import router as collections_router
from backend.db import close_pool, connection, open_pool
from backend.dependencies import require_admin
from backend.object_store import (
    ObjectStorageError,
    ObjectStoreSettings,
    SkillSquareObjectStore,
    StoredObject,
    object_ref_from_row,
)
from backend.repository import RepositorySyncError, materialize_github_repository
from backend.provenance import MAX_COSIGN_BUNDLE_BYTES, verify_cosign_bundle
from backend.security import (
    SECURITY_POLICY_VERSION,
    SecurityPolicyError,
    assert_submission_security_approvable,
    load_security_report,
    mark_submission_security_stale,
    queue_security_scan,
)
from backend.security_scanners import cached_scanner_health
from backend.storage_lifecycle import (
    bind_ready_object,
    mark_object_deleted,
    mark_object_delete_failed,
    mark_object_deleting,
    mark_unbound_object_orphaned,
    register_verified_object,
)
from backend.submission_workflow import WorkflowStateError, require_transition
from backend.auth import Identity, get_identity, router as auth_router
from backend.integration import (
    IntegrationProblem,
    integration_problem_handler,
    router as integration_router,
)


PROJECT_ROOT = Path(__file__).resolve().parents[1]
LOGGER = logging.getLogger("skill-square-api")
MAX_CREATOR_FILE_BYTES = 5 * 1024 * 1024
MAX_CREATOR_PROJECT_BYTES = 20 * 1024 * 1024
MAX_CREATOR_FILES = 100


def _assert_runtime_auth_configuration() -> None:
    if os.getenv("SKILL_SQUARE_DEMO_AUTH", "0").strip() not in {"", "0"}:
        raise RuntimeError("Demo authentication has been removed; delete SKILL_SQUARE_DEMO_AUTH.")


@asynccontextmanager
async def lifespan(_: FastAPI):
    _assert_runtime_auth_configuration()
    _object_store().ensure_ready()
    open_pool()
    yield
    close_pool()


app = FastAPI(
    title="Skill Square API",
    version="0.19.0",
    description="Open-source Agent Skill discovery, creation, submission, review and download API.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        origin.strip()
        for origin in os.getenv(
            "CORS_ORIGINS",
            "http://localhost:15188,http://127.0.0.1:15188",
        ).split(",")
        if origin.strip()
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.include_router(auth_router)
app.include_router(integration_router)
app.include_router(collections_router)
app.include_router(catalog_router)
app.add_exception_handler(IntegrationProblem, integration_problem_handler)


class RepositorySubmission(BaseModel):
    repository_url: HttpUrl
    source_subpath: str | None = None
    title: str
    description: str = ""
    category: str = "其他"
    license: str = "未声明"
    version: str = "0.1.0"
    save_as_draft: bool = False


class ScriptExecutionCapabilities(BaseModel):
    model_config = ConfigDict(extra="forbid")

    network_mode: Literal["none", "reviewed_providers"] = "none"
    mcp_provider_ids: list[Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9._-]{2,127}$")]] = Field(
        default_factory=list,
        max_length=16,
    )
    model_profile_ids: list[Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9._-]{2,127}$")]] = Field(
        default_factory=list,
        max_length=8,
    )
    subprocess_policy: Literal["none", "reviewed_entrypoint_only"] = "none"
    max_cases: int = Field(default=10, ge=1, le=100)
    max_model_calls: int = Field(default=80, ge=0, le=1000)
    max_tool_calls_per_case: int = Field(default=20, ge=0, le=100)
    max_wall_time_seconds: int = Field(default=300, ge=1, le=900)


class ScriptRuntimeApproval(BaseModel):
    model_config = ConfigDict(extra="forbid")

    approved_entrypoint_ids: list[str] = Field(min_length=1, max_length=8)
    runtime_image_id: str = Field(pattern=r"^[a-z0-9][a-z0-9._-]{2,127}$")
    runtime_image_digest: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    adapter_id: str = Field(pattern=r"^[a-z0-9][a-z0-9._-]{2,127}$")
    adapter_digest: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    environment_digest: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    input_schema: dict[str, Any] = Field(default_factory=dict)
    output_schema: dict[str, Any] = Field(default_factory=dict)
    capabilities: ScriptExecutionCapabilities = Field(default_factory=ScriptExecutionCapabilities)


class ReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: Literal["approve", "reject", "request_changes"]
    comment: str
    script_runtime_approval: ScriptRuntimeApproval | None = None


class SubmissionUpdate(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=2000)
    category: str | None = Field(default=None, min_length=1, max_length=50)
    license: str | None = Field(default=None, min_length=1, max_length=80)
    version: str | None = Field(default=None, min_length=1, max_length=50)
    repository_url: HttpUrl | None = None
    source_subpath: str | None = Field(default=None, max_length=500)


class ActionRequest(BaseModel):
    comment: str = Field(default="", max_length=2000)


class AdminQueueReadItem(BaseModel):
    public_id: str = Field(min_length=1, max_length=64)
    updated_at: datetime


class AdminQueueReadRequest(BaseModel):
    items: list[AdminQueueReadItem] = Field(default_factory=list, max_length=100)


CreatorTemplate = Literal[
    "instruction_only",
    "reference_workflow",
    "scripted_tool",
    "enterprise_process",
]


class CreatorProjectCreate(BaseModel):
    display_name: str = Field(min_length=1, max_length=120)
    slug: str = Field(pattern=r"^[a-z0-9]+(?:-[a-z0-9]+)*$", min_length=1, max_length=64)
    description: str = Field(min_length=1, max_length=1024)
    task_goal: str = Field(min_length=1, max_length=2000)
    trigger_examples: list[str] = Field(min_length=1, max_length=5)
    non_trigger_examples: list[str] = Field(default_factory=list, max_length=5)
    category: str = Field(default="其他", min_length=1, max_length=50)
    license: str = Field(default="MIT", min_length=1, max_length=80)
    compatibility: str = Field(default="", max_length=500)
    template_type: CreatorTemplate


class CreatorProjectUpdate(BaseModel):
    revision: int = Field(ge=1)
    display_name: str | None = Field(default=None, min_length=1, max_length=120)
    description: str | None = Field(default=None, min_length=1, max_length=1024)
    task_goal: str | None = Field(default=None, min_length=1, max_length=2000)
    trigger_examples: list[str] | None = Field(default=None, min_length=1, max_length=5)
    non_trigger_examples: list[str] | None = Field(default=None, max_length=5)
    category: str | None = Field(default=None, min_length=1, max_length=50)
    license: str | None = Field(default=None, min_length=1, max_length=80)
    compatibility: str | None = Field(default=None, max_length=500)


class CreatorFileUpdate(BaseModel):
    revision: int = Field(ge=1)
    text_content: str = Field(max_length=500_000)


class CreatorFileCreate(BaseModel):
    path: str = Field(min_length=1, max_length=500)
    file_kind: Literal["script", "reference", "asset", "other"] = "other"
    text_content: str = Field(default="", max_length=500_000)


class CreatorFileRename(BaseModel):
    revision: int = Field(ge=1)
    new_path: str = Field(min_length=1, max_length=500)


class CreatorSubmitRequest(BaseModel):
    revision: int = Field(ge=1)
    version: str = Field(default="0.1.0", min_length=1, max_length=50)
    comment: str = Field(default="", max_length=2000)


SUBMISSION_STATUSES = {
    "draft",
    "pending_review",
    "changes_requested",
    "approved",
    "rejected",
    "withdrawn",
    "unpublished",
}

ADMIN_QUEUE_STATUSES = (
    "pending_review",
    "approved",
    "changes_requested",
    "rejected",
    "unpublished",
)


def _public_id() -> str:
    return f"SUB-{datetime.now(UTC):%Y%m%d}-{secrets.token_hex(3).upper()}"


def _market_public_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_urlsafe(12).replace('-', '').replace('_', '')[:16]}"


def _digest_label(value: str) -> str:
    return f"sha256:{value}"


def _artifact_filename(slug: str, version: str) -> str:
    safe_version = re.sub(r"[^A-Za-z0-9._-]+", "-", version).strip("-") or "version"
    return f"{slug}-{safe_version}.zip"


@lru_cache(maxsize=8)
def _cached_object_store(project_root: str, settings: ObjectStoreSettings) -> SkillSquareObjectStore:
    return SkillSquareObjectStore(Path(project_root), settings)


def _object_store() -> SkillSquareObjectStore:
    return _cached_object_store(str(PROJECT_ROOT.resolve()), ObjectStoreSettings.from_env())


def _write_submission_archive(
    public_id: str,
    filename: str,
    content: bytes,
    *,
    sha256: str,
) -> StoredObject:
    stored = _object_store().put_submission(public_id, filename, content, sha256=sha256)
    register_verified_object(stored, object_kind="submission")
    return stored


def _read_storage_bytes(reference: StoredObject | str, *, expected_sha256: str = "") -> bytes:
    try:
        return _object_store().read_bytes(reference, expected_sha256=expected_sha256)
    except ObjectStorageError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


def _delete_storage_object(reference: StoredObject | str) -> None:
    if not reference:
        return
    location = reference if isinstance(reference, StoredObject) else _object_store().stat(reference)
    storage_object_id = mark_object_deleting(location)
    try:
        _object_store().delete(location)
    except Exception as exc:
        mark_object_delete_failed(storage_object_id, str(exc))
        raise
    mark_object_deleted(storage_object_id)


def _record_failed_publication(
    tracker: dict[str, StoredObject],
    error: Exception,
) -> None:
    location = tracker.get("object")
    if location is None:
        return
    try:
        mark_unbound_object_orphaned(location, str(error))
    except Exception:
        LOGGER.exception("failed to record an unbound published artifact for reconciliation")


def _storage_columns(location: StoredObject) -> tuple[str, str, str, str, str]:
    return location.database_values()


def _require_submission_transition(action: str, current_status: str):
    try:
        return require_transition(action, current_status)
    except WorkflowStateError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


def _submission_object(row: dict) -> StoredObject:
    return object_ref_from_row(
        row,
        prefix="archive",
        legacy_field="archive_path",
        digest_field="artifact_sha256",
        size_field="file_size_bytes",
    )


def _published_object(row: dict) -> StoredObject:
    return object_ref_from_row(
        row,
        prefix="published",
        legacy_field="published_artifact_path",
        digest_field="published_artifact_sha256",
        size_field="artifact_size_bytes",
    )


def _publish_submission_artifact(
    conn,
    submission: dict,
    *,
    script_runtime_approval: dict | None = None,
    reviewed_by_id: int | None = None,
    reviewed_by_public_id: str | None = None,
    publication_tracker: dict[str, StoredObject] | None = None,
) -> dict:
    if submission["source_type"] == "repository" and (
        submission.get("repository_sync_status") != "synced" or not submission.get("source_commit_sha")
    ):
        raise HTTPException(status_code=409, detail="公开仓库必须先同步并固定 commit，才能批准发布")
    if not submission.get("archive_path"):
        raise HTTPException(status_code=409, detail="仓库来源尚未同步成不可变制品，不能直接批准发布")
    submission_object = _submission_object(submission)
    content = _read_storage_bytes(submission_object)
    inspected = inspect_zip(content)
    source_digest = hashlib.sha256(content).hexdigest()
    if submission.get("artifact_sha256") and submission["artifact_sha256"] != source_digest:
        raise HTTPException(status_code=409, detail="提交制品摘要与审核记录不一致，已中止发布")

    slug = inspected["metadata"]["name"]
    skill_row = conn.execute(
        "select * from skill_square.skills where slug = %s for update",
        (slug,),
    ).fetchone()
    if skill_row and skill_row["publisher_id"] != submission["submitter_id"]:
        raise HTTPException(status_code=409, detail="该 Skill 标识已由其他发布者占用")
    if not skill_row:
        skill_row = conn.execute(
            """
            insert into skill_square.skills
              (public_id, slug, display_name, description, category, license, publisher_id)
            values (%s, %s, %s, %s, %s, %s, %s)
            returning *
            """,
            (
                _market_public_id("sk"),
                slug,
                submission["title"],
                submission["description"],
                submission["category"],
                submission["license"],
                submission["submitter_id"],
            ),
        ).fetchone()
    else:
        skill_row = conn.execute(
            """
            update skill_square.skills
            set display_name = %s, description = %s, category = %s, license = %s
            where id = %s returning *
            """,
            (submission["title"], submission["description"], submission["category"], submission["license"], skill_row["id"]),
        ).fetchone()

    artifact_version_id = _market_public_id("sav")
    execution_profile = None
    execution_profile_digest = None
    if script_runtime_approval is not None:
        if reviewed_by_id is None or not reviewed_by_public_id:
            raise HTTPException(status_code=422, detail="脚本运行授权缺少审核员身份")
        execution_profile, execution_profile_digest = build_execution_profile(
            inspected,
            profile_id=_market_public_id("sep"),
            artifact_version_id=artifact_version_id,
            artifact_digest=source_digest,
            reviewed_by=reviewed_by_public_id,
            reviewed_at=datetime.now(UTC).isoformat(),
            approval=script_runtime_approval,
        )
    manifest = build_normalized_manifest(
        inspected,
        skill_id=skill_row["public_id"],
        artifact_version_id=artifact_version_id,
        version=submission["version"],
        license_name=submission["license"],
        execution_profile=execution_profile,
        execution_profile_digest=execution_profile_digest,
    )
    manifest_digest = hashlib.sha256(canonical_json_bytes(manifest)).hexdigest()
    capabilities_digest = hashlib.sha256(canonical_json_bytes(manifest["requested_capabilities"])).hexdigest()
    try:
        published_object = _object_store().put_artifact(content, sha256=source_digest)
        register_verified_object(published_object, object_kind="published_artifact")
        if publication_tracker is not None:
            publication_tracker["object"] = published_object
    except ObjectStorageError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    try:
        source_object = _object_store().stat(
            submission_object,
            expected_sha256=source_digest,
        )
    except ObjectStorageError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    source_type = "creator" if submission.get("creator_project_id") else submission["source_type"]
    version_row = conn.execute(
        """
        insert into skill_square.skill_artifact_versions (
          public_id, skill_id, submission_id, version, source_type, source_url, source_subpath, source_commit_sha,
          source_artifact_path, source_storage_provider, source_bucket, source_object_key, source_version_id,
          published_artifact_path, published_storage_provider, published_bucket, published_object_key,
          published_version_id, source_artifact_sha256,
          published_artifact_sha256, normalized_manifest_sha256, requested_capabilities_sha256,
          artifact_size_bytes, normalized_manifest, runtime_policy,
          install_policy, content_mode, execution_policy,
          execution_profile_id, execution_profile_digest
        ) values (
          %s, %s, %s, %s, %s, %s, %s, %s,
          %s, %s, %s, %s, %s,
          %s, %s, %s, %s, %s,
          %s, %s, %s, %s, %s, %s::jsonb, %s,
          %s, %s, %s, %s, %s
        )
        returning *
        """,
        (
            artifact_version_id,
            skill_row["id"],
            submission["id"],
            submission["version"],
            source_type,
            submission.get("source_url"),
            submission.get("source_subpath"),
            submission.get("source_commit_sha"),
            *_storage_columns(source_object),
            *_storage_columns(published_object),
            source_digest,
            source_digest,
            manifest_digest,
            capabilities_digest,
            len(content),
            json.dumps(manifest, ensure_ascii=False),
            manifest["classification"]["runtime_policy"],
            manifest["distribution_policy"]["install_policy"],
            manifest["distribution_policy"]["content_mode"],
            manifest["distribution_policy"]["execution_policy"],
            manifest["distribution_policy"]["execution_profile_id"],
            (
                manifest["distribution_policy"]["execution_profile_digest"].removeprefix("sha256:")
                if manifest["distribution_policy"]["execution_profile_digest"]
                else None
            ),
        ),
    ).fetchone()
    if execution_profile is not None and execution_profile_digest is not None:
        conn.execute(
            """
            insert into skill_square.skill_execution_profiles (
              public_id, artifact_version_id, schema_version, approval_revision,
              profile, profile_sha256, reviewed_by, reviewed_at
            ) values (%s, %s, %s, %s, %s::jsonb, %s, %s, %s)
            """,
            (
                execution_profile["profile_id"],
                version_row["id"],
                execution_profile["schema_version"],
                execution_profile["approval_revision"],
                json.dumps(execution_profile, ensure_ascii=False),
                execution_profile_digest,
                reviewed_by_id,
                datetime.fromisoformat(execution_profile["reviewed_at"]),
            ),
        )
    bind_ready_object(
        conn,
        published_object,
        owner_type="artifact_version",
        owner_id=version_row["id"],
        owner_public_id=version_row["public_id"],
    )
    with conn.cursor() as cursor:
        cursor.executemany(
            """
            insert into skill_square.skill_files
              (artifact_version_id, path, normalized_path, size_bytes, sha256, media_type,
               file_kind, file_role, is_executable)
            values (%s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            [
                (
                    version_row["id"], item["path"], item["normalized_path"], item["size_bytes"],
                    item["sha256"], item["media_type"], item["file_kind"],
                    item["file_role"], item["is_executable"],
                )
                for item in inspected["files"]
            ],
        )
    return version_row


def _creator_public_id() -> str:
    return f"CRT-{datetime.now(UTC):%Y%m%d}-{secrets.token_hex(3).upper()}"


def _clean_examples(values: list[str]) -> list[str]:
    return [value.strip() for value in values if value.strip()]


def _validate_creator_path(path: str, *, allow_skill_md: bool = True) -> str:
    cleaned = path.strip().replace("\\", "/")
    if (
        not cleaned
        or cleaned.startswith("/")
        or ".." in cleaned.split("/")
        or "//" in cleaned
        or len(cleaned) > 500
        or any(ord(character) < 32 for character in cleaned)
    ):
        raise HTTPException(status_code=422, detail="文件路径不安全")
    if not allow_skill_md and cleaned.casefold() == "skill.md":
        raise HTTPException(status_code=409, detail="根目录 SKILL.md 不能重命名或删除")
    return cleaned


def _creator_file_kind(path: str, fallback: str = "other") -> str:
    lowered = path.casefold()
    if lowered == "skill.md":
        return "skill"
    if lowered.startswith("scripts/"):
        return "script"
    if lowered.startswith("references/"):
        return "reference"
    if lowered.startswith("assets/"):
        return "asset"
    return fallback


def _yaml_value(value: str) -> str:
    return json.dumps(value.strip(), ensure_ascii=False)


def _creator_template_files(project: dict) -> list[dict]:
    metadata = project.get("metadata") or {}
    task_goal = metadata.get("task_goal", "完成用户指定的任务")
    triggers = _clean_examples(metadata.get("trigger_examples") or [])
    non_triggers = _clean_examples(metadata.get("non_trigger_examples") or [])
    template_type = project["template_type"]

    workflow = {
        "instruction_only": [
            "确认用户目标、输入材料和期望输出。",
            "按任务目标完成处理，并明确区分事实与推测。",
            "检查结果是否完整、准确且能直接交付。",
        ],
        "reference_workflow": [
            "确认用户目标、输入材料和期望输出。",
            "阅读 `references/GUIDE.md` 中与当前任务相关的规则。",
            "依据参考规则完成处理，保留关键依据。",
            "检查结果是否符合参考口径并能回溯到输入。",
        ],
        "scripted_tool": [
            "确认输入格式、运行环境和预期产物。",
            "检查 `scripts/main.py` 的参数与限制。",
            "运行脚本完成确定性处理，不要跳过错误信息。",
            "验证输出文件与用户目标一致后再交付。",
        ],
        "enterprise_process": [
            "确认业务背景、责任人和需要遵循的流程。",
            "阅读 `references/POLICY.md`，识别必须人工确认的节点。",
            "按顺序执行流程并记录关键决定与依据。",
            "在对外提交前复核权限、敏感信息和审批状态。",
        ],
    }[template_type]

    frontmatter = [
        "---",
        f"name: {project['slug']}",
        f"description: {_yaml_value(project['description'])}",
        f"license: {_yaml_value(project['license'])}",
    ]
    if project.get("compatibility", "").strip():
        frontmatter.append(f"compatibility: {_yaml_value(project['compatibility'])}")
    frontmatter.extend(["---", ""])
    body = [
        f"# {project['display_name']}",
        "",
        "## 目标",
        "",
        task_goal.strip(),
        "",
        "## 工作流程",
        "",
        *[f"{index}. {item}" for index, item in enumerate(workflow, 1)],
    ]
    if triggers:
        body.extend(["", "## 输入示例", "", *[f"- {item}" for item in triggers]])
    body.extend(["", "## 边界", "", "- 不虚构输入中不存在的事实、来源或结果。"])
    if non_triggers:
        body.extend([*[f"- 不执行：{item}" for item in non_triggers]])
    skill_md = "\n".join(frontmatter + body).rstrip() + "\n"

    files = [{"path": "SKILL.md", "file_kind": "skill", "mime_type": "text/markdown", "text_content": skill_md}]
    if template_type == "reference_workflow":
        files.append({
            "path": "references/GUIDE.md",
            "file_kind": "reference",
            "mime_type": "text/markdown",
            "text_content": "# 参考规则\n\n在这里补充任务所需的详细口径、步骤、示例或领域知识。只保留执行 Skill 时真正需要查阅的内容。\n",
        })
    elif template_type == "scripted_tool":
        files.append({
            "path": "scripts/main.py",
            "file_kind": "script",
            "mime_type": "text/x-python",
            "text_content": "\"\"\"Replace this scaffold with the deterministic task implementation.\"\"\"\n\n\ndef main() -> None:\n    raise SystemExit(\"Implement scripts/main.py before publishing this Skill.\")\n\n\nif __name__ == \"__main__\":\n    main()\n",
        })
    elif template_type == "enterprise_process":
        files.append({
            "path": "references/POLICY.md",
            "file_kind": "reference",
            "mime_type": "text/markdown",
            "text_content": "# 流程与政策\n\n在这里列出必须遵循的审批节点、权限边界、留痕要求与升级路径。\n",
        })
    return files


def _creator_validation(project: dict, files: list[dict]) -> dict:
    errors: list[str] = []
    warnings: list[str] = []
    skill_file = next((item for item in files if item["path"] == "SKILL.md"), None)
    skill_content = (skill_file or {}).get("text_content") or ""
    frontmatter_ok = skill_content.startswith("---\n") and "\n---\n" in skill_content[4:]
    name_ok = bool(re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", project["slug"])) and len(project["slug"]) <= 64
    description_ok = bool(project["description"].strip()) and any(
        marker in project["description"].casefold()
        for marker in ("适用", "用于", "需要", "当", "when", "use ")
    )
    if not skill_file:
        errors.append("项目必须包含根目录 SKILL.md")
    elif not frontmatter_ok:
        errors.append("SKILL.md 必须以完整 YAML frontmatter 开头")
    if not name_ok:
        errors.append("Skill 标识必须是 64 字符内的小写 kebab-case")
    if skill_file and f"name: {project['slug']}" not in skill_content:
        errors.append("SKILL.md 中的 name 与项目标识不一致")
    if skill_file and not re.search(r"^description:\s*.+$", skill_content, re.MULTILINE):
        errors.append("SKILL.md frontmatter 缺少 description")
    if not description_ok:
        warnings.append("建议在描述中同时写清楚能力与适用场景")
    if project["template_type"] == "scripted_tool" and "Implement scripts/main.py" in next(
        (item.get("text_content") or "" for item in files if item["path"] == "scripts/main.py"), ""
    ):
        warnings.append("脚本仍是模板占位内容，发布前需要实现")
    checks = [
        {"label": "名称符合 kebab-case", "passed": name_ok},
        {"label": "描述包含适用场景", "passed": description_ok},
        {"label": "已生成有效的 SKILL.md", "passed": bool(skill_file and frontmatter_ok)},
        {"label": "项目文件路径安全", "passed": all(not item["path"].startswith("/") and ".." not in item["path"].split("/") for item in files)},
    ]
    return {
        "valid": not errors,
        "errors": errors,
        "warnings": warnings,
        "checks": checks,
        "file_count": len(files),
    }


def _creator_project_detail(conn, public_id: str, owner_id: int) -> dict | None:
    row = conn.execute(
        """
        select p.*, count(f.id)::integer as file_count
        from skill_square.creator_projects p
        left join skill_square.creator_files f on f.project_id = p.id
        where p.public_id = %s and p.owner_id = %s
        group by p.id
        """,
        (public_id, owner_id),
    ).fetchone()
    if not row:
        return None
    files = conn.execute(
        """
        select path, file_kind, mime_type, size_bytes, sha256, text_content,
               binary_content is not null as is_binary, source, revision, updated_at
        from skill_square.creator_files
        where project_id = %s order by case when path = 'SKILL.md' then 0 else 1 end, path
        """,
        (row["id"],),
    ).fetchall()
    payload = dict(row)
    payload["metadata"] = payload.get("metadata") or {}
    payload["validation_summary"] = payload.get("validation_summary") or {}
    payload["files"] = [dict(item) for item in files]
    payload["latest_submission"] = None
    if row.get("latest_submission_id"):
        submission = conn.execute(
            """
            select public_id, status, version, submitted_at, reviewed_at, published_at
            from skill_square.submissions where id = %s
            """,
            (row["latest_submission_id"],),
        ).fetchone()
        payload["latest_submission"] = dict(submission) if submission else None
    return payload


def _upsert_creator_file(conn, project_id: int, file: dict, source: str = "template") -> None:
    content = file.get("text_content") or ""
    encoded = content.encode("utf-8")
    conn.execute(
        """
        insert into skill_square.creator_files (
          project_id, path, file_kind, mime_type, size_bytes, sha256, text_content, source
        ) values (%s, %s, %s, %s, %s, %s, %s, %s)
        on conflict (project_id, path) do update
        set file_kind = excluded.file_kind, mime_type = excluded.mime_type,
            size_bytes = excluded.size_bytes, sha256 = excluded.sha256,
            text_content = excluded.text_content, source = excluded.source,
            revision = skill_square.creator_files.revision + 1
        """,
        (
            project_id,
            file["path"],
            file["file_kind"],
            file.get("mime_type", "text/plain"),
            len(encoded),
            hashlib.sha256(encoded).hexdigest(),
            content,
            source,
        ),
    )


def _creator_archive_bytes(project: dict, files: list[dict]) -> bytes:
    buffer = BytesIO()
    with ZipFile(buffer, "w", compression=ZIP_DEFLATED, compresslevel=9) as archive:
        for file in sorted(files, key=lambda item: item["path"]):
            path = _validate_creator_path(file["path"])
            content = file.get("binary_content")
            if content is None:
                content = (file.get("text_content") or "").encode("utf-8")
            info = ZipInfo(path, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            archive.writestr(info, bytes(content))
    return buffer.getvalue()


def _refresh_creator_validation(conn, project: dict) -> dict:
    files = conn.execute(
        """
        select path, text_content from skill_square.creator_files
        where project_id = %s order by path
        """,
        (project["id"],),
    ).fetchall()
    validation = _creator_validation(project, [dict(item) for item in files])
    conn.execute(
        """
        update skill_square.creator_projects
        set status = %s, validation_summary = %s::jsonb, revision = revision + 1
        where id = %s
        """,
        ("ready" if validation["valid"] else "draft", json.dumps(validation, ensure_ascii=False), project["id"]),
    )
    return validation


def _submission_payload(row: dict, files: list[dict] | None = None, reviews: list[dict] | None = None) -> dict:
    payload = dict(row)
    payload["metadata"] = payload.get("metadata") or {}
    payload["scan_summary"] = payload.get("scan_summary") or {}
    payload["files"] = files or []
    payload["reviews"] = reviews or []
    return payload


def _record_event(
    conn,
    submission: dict,
    actor_id: int | None,
    event_type: str,
    from_status: str | None,
    to_status: str | None,
    comment: str = "",
    metadata: dict | None = None,
) -> None:
    conn.execute(
        """
        insert into skill_square.submission_events (
          submission_id, submission_public_id, actor_id, event_type,
          from_status, to_status, comment, metadata
        ) values (%s, %s, %s, %s, %s, %s, %s, %s::jsonb)
        """,
        (
            submission["id"],
            submission["public_id"],
            actor_id,
            event_type,
            from_status,
            to_status,
            comment.strip(),
            json.dumps(metadata or {}),
        ),
    )


def _queue_submission_security(
    conn,
    submission: dict,
    *,
    trigger_type: str,
    actor_id: int | None,
    rescan: bool = False,
) -> dict:
    try:
        scan_run = queue_security_scan(
            conn,
            dict(submission),
            trigger_type=trigger_type,
            requested_by_id=actor_id,
        )
    except SecurityPolicyError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    _record_event(
        conn,
        submission,
        actor_id,
        "security_rescan_requested" if rescan else "security_scan_queued",
        submission.get("status"),
        submission.get("status"),
        "管理员请求重新安全扫描" if rescan else "制品已进入持久安全扫描队列",
        {
            "scan_run_id": scan_run["public_id"],
            "artifact_sha256": scan_run["artifact_sha256"],
            "policy_version": scan_run["policy_version"],
        },
    )
    return dict(
        conn.execute(
            "select * from skill_square.submissions where id = %s",
            (submission["id"],),
        ).fetchone()
    )


def _pending_security_report(submission: dict) -> dict:
    return {
        "scan_run_id": None,
        "artifact_digest": (
            _digest_label(submission["artifact_sha256"])
            if submission.get("artifact_sha256")
            else None
        ),
        "status": submission.get("security_status") or "not_scanned",
        "verdict": submission.get("security_verdict") or "pending",
        "risk_level": submission.get("security_risk_level") or "unknown",
        "policy_version": submission.get("security_policy_version"),
        "scanner_bundle_digest": None,
        "trigger_type": None,
        "summary": {},
        "failure": None,
        "started_at": None,
        "completed_at": None,
        "created_at": None,
        "scanners": [],
        "findings": [],
        "history": [],
    }


def _submission_detail(conn, public_id: str, submitter_id: int | None = None) -> dict | None:
    params: list[object] = [public_id]
    owner_clause = ""
    if submitter_id is not None:
        owner_clause = "and s.submitter_id = %s"
        params.append(submitter_id)
    row = conn.execute(
        f"""
        select s.*, u.email as submitter_email, u.display_name as submitter_name,
               cp.public_id as creator_project_public_id
        from skill_square.submissions s
        join skill_square.app_users u on u.id = s.submitter_id
        left join skill_square.creator_projects cp on cp.id = s.creator_project_id
        where s.public_id = %s {owner_clause}
        """,
        params,
    ).fetchone()
    if not row:
        return None
    files = conn.execute(
        """
        select path, size_bytes, sha256, media_type, file_kind, file_role, is_executable
        from skill_square.submission_files
        where submission_id = %s order by path
        """,
        (row["id"],),
    ).fetchall()
    reviews = conn.execute(
        """
        select r.decision, r.comment, r.created_at, u.display_name as reviewer_name
        from skill_square.reviews r
        join skill_square.app_users u on u.id = r.reviewer_id
        where r.submission_id = %s order by r.created_at desc
        """,
        (row["id"],),
    ).fetchall()
    events = conn.execute(
        """
        select e.event_type, e.from_status, e.to_status, e.comment, e.metadata,
               e.created_at, coalesce(u.display_name, '系统') as actor_name
        from skill_square.submission_events e
        left join skill_square.app_users u on u.id = e.actor_id
        where e.submission_public_id = %s order by e.created_at desc, e.id desc
        """,
        (public_id,),
    ).fetchall()
    payload = _submission_payload(row, [dict(item) for item in files], [dict(item) for item in reviews])
    payload["events"] = [dict(item) for item in events]
    return payload


@app.get("/api/health")
def health() -> dict:
    with connection() as conn:
        database = conn.execute("select current_database() as name").fetchone()["name"]
    return {"status": "ok", "database": database, "schema": "skill_square"}


@app.get("/api/me")
def me(identity: Annotated[Identity, Depends(get_identity)]) -> Identity:
    return identity


@app.get("/api/creator/projects")
def list_creator_projects(
    identity: Annotated[Identity, Depends(get_identity)],
    status: Literal["draft", "ready", "submitted", "archived"] | None = Query(default=None),
) -> list[dict]:
    params: list[object] = [identity.id]
    status_clause = ""
    if status:
        status_clause = "and p.status = %s"
        params.append(status)
    with connection() as conn:
        rows = conn.execute(
            f"""
            select p.public_id, p.slug, p.display_name, p.description, p.category,
                   p.license, p.compatibility, p.template_type, p.status, p.revision,
                   p.metadata, p.validation_summary, p.created_at, p.updated_at,
                   count(f.id)::integer as file_count
            from skill_square.creator_projects p
            left join skill_square.creator_files f on f.project_id = p.id
            where p.owner_id = %s {status_clause}
            group by p.id order by p.updated_at desc
            """,
            params,
        ).fetchall()
    return [dict(row) for row in rows]


@app.post("/api/creator/projects", status_code=201)
def create_creator_project(
    payload: CreatorProjectCreate,
    identity: Annotated[Identity, Depends(get_identity)],
) -> dict:
    triggers = _clean_examples(payload.trigger_examples)
    if not triggers:
        raise HTTPException(status_code=422, detail="请至少填写一个真实的使用示例")
    metadata = {
        "task_goal": payload.task_goal.strip(),
        "trigger_examples": triggers,
        "non_trigger_examples": _clean_examples(payload.non_trigger_examples),
    }
    public_id = _creator_public_id()
    try:
        with connection() as conn:
            with conn.transaction():
                row = conn.execute(
                    """
                    insert into skill_square.creator_projects (
                      public_id, owner_id, slug, display_name, description, category,
                      license, compatibility, template_type, metadata
                    ) values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb)
                    returning *
                    """,
                    (
                        public_id,
                        identity.id,
                        payload.slug.strip(),
                        payload.display_name.strip(),
                        payload.description.strip(),
                        payload.category.strip(),
                        payload.license.strip(),
                        payload.compatibility.strip(),
                        payload.template_type,
                        json.dumps(metadata, ensure_ascii=False),
                    ),
                ).fetchone()
                project = dict(row)
                project["metadata"] = metadata
                files = _creator_template_files(project)
                for file in files:
                    _upsert_creator_file(conn, row["id"], file)
                validation = _creator_validation(project, files)
                conn.execute(
                    """
                    update skill_square.creator_projects
                    set status = %s, validation_summary = %s::jsonb
                    where id = %s
                    """,
                    ("ready" if validation["valid"] else "draft", json.dumps(validation, ensure_ascii=False), row["id"]),
                )
                result = _creator_project_detail(conn, public_id, identity.id)
    except UniqueViolation as exc:
        raise HTTPException(status_code=409, detail="你已经创建过同名标识的 Skill") from exc
    return result


@app.get("/api/creator/projects/{public_id}")
def get_creator_project(
    public_id: str,
    identity: Annotated[Identity, Depends(get_identity)],
) -> dict:
    with connection() as conn:
        project = _creator_project_detail(conn, public_id, identity.id)
    if not project:
        raise HTTPException(status_code=404, detail="创建项目不存在")
    return project


@app.patch("/api/creator/projects/{public_id}")
def update_creator_project(
    public_id: str,
    payload: CreatorProjectUpdate,
    identity: Annotated[Identity, Depends(get_identity)],
) -> dict:
    changes = payload.model_dump(exclude_unset=True)
    expected_revision = changes.pop("revision")
    with connection() as conn:
        with conn.transaction():
            current = conn.execute(
                """
                select * from skill_square.creator_projects
                where public_id = %s and owner_id = %s for update
                """,
                (public_id, identity.id),
            ).fetchone()
            if not current:
                raise HTTPException(status_code=404, detail="创建项目不存在")
            if current["revision"] != expected_revision:
                raise HTTPException(status_code=409, detail="项目已在其他页面更新，请刷新后重试")
            if current["status"] in {"submitted", "archived"}:
                raise HTTPException(status_code=409, detail="当前状态不允许继续编辑")

            next_project = dict(current)
            metadata = dict(current.get("metadata") or {})
            for key in ("task_goal", "trigger_examples", "non_trigger_examples"):
                if key in changes:
                    value = changes.pop(key)
                    metadata[key] = _clean_examples(value) if isinstance(value, list) else value.strip()
            if "trigger_examples" in metadata and not metadata["trigger_examples"]:
                raise HTTPException(status_code=422, detail="请至少保留一个真实的使用示例")
            for key, value in changes.items():
                next_project[key] = value.strip() if isinstance(value, str) else value
            next_project["metadata"] = metadata

            updated = conn.execute(
                """
                update skill_square.creator_projects
                set display_name = %s, description = %s, category = %s, license = %s,
                    compatibility = %s, metadata = %s::jsonb, revision = revision + 1
                where id = %s and revision = %s returning *
                """,
                (
                    next_project["display_name"],
                    next_project["description"],
                    next_project["category"],
                    next_project["license"],
                    next_project["compatibility"],
                    json.dumps(metadata, ensure_ascii=False),
                    current["id"],
                    expected_revision,
                ),
            ).fetchone()
            if not updated:
                raise HTTPException(status_code=409, detail="项目已在其他页面更新，请刷新后重试")
            regenerated = _creator_template_files({**dict(updated), "metadata": metadata})
            for file in regenerated:
                _upsert_creator_file(conn, current["id"], file, "generated")
            db_files = conn.execute(
                "select path, text_content from skill_square.creator_files where project_id = %s order by path",
                (current["id"],),
            ).fetchall()
            validation = _creator_validation({**dict(updated), "metadata": metadata}, [dict(item) for item in db_files])
            conn.execute(
                """
                update skill_square.creator_projects set status = %s, validation_summary = %s::jsonb
                where id = %s
                """,
                ("ready" if validation["valid"] else "draft", json.dumps(validation, ensure_ascii=False), current["id"]),
            )
            result = _creator_project_detail(conn, public_id, identity.id)
    return result


@app.put("/api/creator/projects/{public_id}/files/{file_path:path}")
def update_creator_file(
    public_id: str,
    file_path: str,
    payload: CreatorFileUpdate,
    identity: Annotated[Identity, Depends(get_identity)],
) -> dict:
    file_path = _validate_creator_path(file_path)
    content_bytes = payload.text_content.encode("utf-8")
    with connection() as conn:
        with conn.transaction():
            row = conn.execute(
                """
                select p.id as project_id, p.*, f.id as file_id, f.revision as file_revision,
                       f.binary_content is not null as file_is_binary
                from skill_square.creator_projects p
                join skill_square.creator_files f on f.project_id = p.id and f.path = %s
                where p.public_id = %s and p.owner_id = %s for update of p, f
                """,
                (file_path, public_id, identity.id),
            ).fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="项目文件不存在")
            if row["status"] in {"submitted", "archived"}:
                raise HTTPException(status_code=409, detail="当前状态不允许继续编辑")
            if row["file_is_binary"]:
                raise HTTPException(status_code=409, detail="二进制资源不能使用文本编辑器保存")
            if row["file_revision"] != payload.revision:
                raise HTTPException(status_code=409, detail="文件已在其他页面更新，请刷新后重试")
            if len(content_bytes) > MAX_CREATOR_FILE_BYTES:
                raise HTTPException(status_code=413, detail="单个创建器文件不能超过 5 MB")
            totals = conn.execute(
                """
                select coalesce(sum(size_bytes), 0)::bigint as total_bytes
                from skill_square.creator_files where project_id = %s and id <> %s
                """,
                (row["project_id"], row["file_id"]),
            ).fetchone()
            if totals["total_bytes"] + len(content_bytes) > MAX_CREATOR_PROJECT_BYTES:
                raise HTTPException(status_code=413, detail="创建项目总大小不能超过 20 MB")
            updated_file = conn.execute(
                """
                update skill_square.creator_files
                set text_content = %s, size_bytes = %s, sha256 = %s,
                    source = 'user', revision = revision + 1
                where id = %s and revision = %s returning id
                """,
                (
                    payload.text_content,
                    len(content_bytes),
                    hashlib.sha256(content_bytes).hexdigest(),
                    row["file_id"],
                    payload.revision,
                ),
            ).fetchone()
            if not updated_file:
                raise HTTPException(status_code=409, detail="文件已在其他页面更新，请刷新后重试")
            project = dict(row)
            _refresh_creator_validation(conn, project)
            result = _creator_project_detail(conn, public_id, identity.id)
    return result


@app.post("/api/creator/projects/{public_id}/files", status_code=201)
def create_creator_file(
    public_id: str,
    payload: CreatorFileCreate,
    identity: Annotated[Identity, Depends(get_identity)],
) -> dict:
    path = _validate_creator_path(payload.path)
    if path.casefold() == "skill.md":
        raise HTTPException(status_code=409, detail="项目已经包含根目录 SKILL.md")
    content = payload.text_content.encode("utf-8")
    if len(content) > MAX_CREATOR_FILE_BYTES:
        raise HTTPException(status_code=413, detail="单个创建器文件不能超过 5 MB")
    try:
        with connection() as conn:
            with conn.transaction():
                project = conn.execute(
                    """
                    select * from skill_square.creator_projects
                    where public_id = %s and owner_id = %s for update
                    """,
                    (public_id, identity.id),
                ).fetchone()
                if not project:
                    raise HTTPException(status_code=404, detail="创建项目不存在")
                if project["status"] in {"submitted", "archived"}:
                    raise HTTPException(status_code=409, detail="当前状态不允许新增文件")
                totals = conn.execute(
                    """
                    select count(*)::integer as file_count, coalesce(sum(size_bytes), 0)::bigint as total_bytes
                    from skill_square.creator_files where project_id = %s
                    """,
                    (project["id"],),
                ).fetchone()
                if totals["file_count"] >= MAX_CREATOR_FILES:
                    raise HTTPException(status_code=413, detail="创建项目最多包含 100 个文件")
                if totals["total_bytes"] + len(content) > MAX_CREATOR_PROJECT_BYTES:
                    raise HTTPException(status_code=413, detail="创建项目总大小不能超过 20 MB")
                file_kind = _creator_file_kind(path, payload.file_kind)
                conn.execute(
                    """
                    insert into skill_square.creator_files (
                      project_id, path, file_kind, mime_type, size_bytes, sha256,
                      text_content, source
                    ) values (%s, %s, %s, %s, %s, %s, %s, 'user')
                    """,
                    (
                        project["id"], path, file_kind,
                        mimetypes.guess_type(path)[0] or "text/plain", len(content),
                        hashlib.sha256(content).hexdigest(), payload.text_content,
                    ),
                )
                _refresh_creator_validation(conn, dict(project))
                result = _creator_project_detail(conn, public_id, identity.id)
    except UniqueViolation as exc:
        raise HTTPException(status_code=409, detail="项目中已经存在同路径文件") from exc
    return result


@app.patch("/api/creator/projects/{public_id}/files/{file_path:path}")
def rename_creator_file(
    public_id: str,
    file_path: str,
    payload: CreatorFileRename,
    identity: Annotated[Identity, Depends(get_identity)],
) -> dict:
    file_path = _validate_creator_path(file_path, allow_skill_md=False)
    new_path = _validate_creator_path(payload.new_path, allow_skill_md=False)
    try:
        with connection() as conn:
            with conn.transaction():
                row = conn.execute(
                    """
                    select p.*, f.id as file_id, f.revision as file_revision, f.file_kind,
                           f.binary_content is not null as file_is_binary
                    from skill_square.creator_projects p
                    join skill_square.creator_files f on f.project_id = p.id and f.path = %s
                    where p.public_id = %s and p.owner_id = %s for update of p, f
                    """,
                    (file_path, public_id, identity.id),
                ).fetchone()
                if not row:
                    raise HTTPException(status_code=404, detail="项目文件不存在")
                if row["status"] in {"submitted", "archived"}:
                    raise HTTPException(status_code=409, detail="当前状态不允许重命名文件")
                if row["file_revision"] != payload.revision:
                    raise HTTPException(status_code=409, detail="文件已在其他页面更新，请刷新后重试")
                if row["file_is_binary"] and not new_path.casefold().startswith("assets/"):
                    raise HTTPException(status_code=422, detail="二进制资源必须保留在 assets/ 目录")
                updated = conn.execute(
                    """
                    update skill_square.creator_files
                    set path = %s, file_kind = %s, mime_type = %s, revision = revision + 1
                    where id = %s and revision = %s returning id
                    """,
                    (
                        new_path, _creator_file_kind(new_path, row["file_kind"]),
                        mimetypes.guess_type(new_path)[0] or "application/octet-stream",
                        row["file_id"], payload.revision,
                    ),
                ).fetchone()
                if not updated:
                    raise HTTPException(status_code=409, detail="文件已在其他页面更新，请刷新后重试")
                _refresh_creator_validation(conn, dict(row))
                result = _creator_project_detail(conn, public_id, identity.id)
    except UniqueViolation as exc:
        raise HTTPException(status_code=409, detail="项目中已经存在目标路径") from exc
    return result


@app.delete("/api/creator/projects/{public_id}/files/{file_path:path}")
def delete_creator_file(
    public_id: str,
    file_path: str,
    revision: Annotated[int, Query(ge=1)],
    identity: Annotated[Identity, Depends(get_identity)],
) -> dict:
    file_path = _validate_creator_path(file_path, allow_skill_md=False)
    with connection() as conn:
        with conn.transaction():
            project = conn.execute(
                """
                select * from skill_square.creator_projects
                where public_id = %s and owner_id = %s for update
                """,
                (public_id, identity.id),
            ).fetchone()
            if not project:
                raise HTTPException(status_code=404, detail="创建项目不存在")
            if project["status"] in {"submitted", "archived"}:
                raise HTTPException(status_code=409, detail="当前状态不允许删除文件")
            deleted = conn.execute(
                """
                delete from skill_square.creator_files
                where project_id = %s and path = %s and revision = %s returning id
                """,
                (project["id"], file_path, revision),
            ).fetchone()
            if not deleted:
                exists = conn.execute(
                    "select 1 from skill_square.creator_files where project_id = %s and path = %s",
                    (project["id"], file_path),
                ).fetchone()
                if exists:
                    raise HTTPException(status_code=409, detail="文件已在其他页面更新，请刷新后重试")
                raise HTTPException(status_code=404, detail="项目文件不存在")
            _refresh_creator_validation(conn, dict(project))
            result = _creator_project_detail(conn, public_id, identity.id)
    return result


@app.post("/api/creator/projects/{public_id}/uploads", status_code=201)
async def upload_creator_asset(
    public_id: str,
    identity: Annotated[Identity, Depends(get_identity)],
    asset: UploadFile = File(...),
    target_path: str | None = Form(default=None),
) -> dict:
    if not asset.filename:
        raise HTTPException(status_code=422, detail="上传文件缺少名称")
    path = _validate_creator_path(target_path or f"assets/{Path(asset.filename).name}", allow_skill_md=False)
    if not path.casefold().startswith("assets/"):
        raise HTTPException(status_code=422, detail="二进制资源必须放在 assets/ 目录")
    content = await asset.read(MAX_CREATOR_FILE_BYTES + 1)
    if len(content) > MAX_CREATOR_FILE_BYTES:
        raise HTTPException(status_code=413, detail="单个资源文件不能超过 5 MB")
    try:
        with connection() as conn:
            with conn.transaction():
                project = conn.execute(
                    """
                    select * from skill_square.creator_projects
                    where public_id = %s and owner_id = %s for update
                    """,
                    (public_id, identity.id),
                ).fetchone()
                if not project:
                    raise HTTPException(status_code=404, detail="创建项目不存在")
                if project["status"] in {"submitted", "archived"}:
                    raise HTTPException(status_code=409, detail="当前状态不允许上传资源")
                totals = conn.execute(
                    """
                    select count(*)::integer as file_count, coalesce(sum(size_bytes), 0)::bigint as total_bytes
                    from skill_square.creator_files where project_id = %s
                    """,
                    (project["id"],),
                ).fetchone()
                if totals["file_count"] >= MAX_CREATOR_FILES:
                    raise HTTPException(status_code=413, detail="创建项目最多包含 100 个文件")
                if totals["total_bytes"] + len(content) > MAX_CREATOR_PROJECT_BYTES:
                    raise HTTPException(status_code=413, detail="创建项目总大小不能超过 20 MB")
                conn.execute(
                    """
                    insert into skill_square.creator_files (
                      project_id, path, file_kind, mime_type, size_bytes, sha256,
                      binary_content, source
                    ) values (%s, %s, 'asset', %s, %s, %s, %s, 'user')
                    """,
                    (
                        project["id"], path,
                        asset.content_type or mimetypes.guess_type(path)[0] or "application/octet-stream",
                        len(content), hashlib.sha256(content).hexdigest(), content,
                    ),
                )
                _refresh_creator_validation(conn, dict(project))
                result = _creator_project_detail(conn, public_id, identity.id)
    except UniqueViolation as exc:
        raise HTTPException(status_code=409, detail="项目中已经存在同路径资源") from exc
    return result


@app.get("/api/creator/projects/{public_id}/download")
def download_creator_project(
    public_id: str,
    identity: Annotated[Identity, Depends(get_identity)],
) -> StreamingResponse:
    with connection() as conn:
        project = conn.execute(
            "select * from skill_square.creator_projects where public_id = %s and owner_id = %s",
            (public_id, identity.id),
        ).fetchone()
        if not project:
            raise HTTPException(status_code=404, detail="创建项目不存在")
        files = conn.execute(
            """
            select path, text_content, binary_content from skill_square.creator_files
            where project_id = %s order by path
            """,
            (project["id"],),
        ).fetchall()
    archive = _creator_archive_bytes(dict(project), [dict(item) for item in files])
    inspect_zip(archive)
    return StreamingResponse(
        BytesIO(archive),
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{project["slug"]}.zip"'},
    )


@app.post("/api/creator/projects/{public_id}/submit", status_code=201)
def submit_creator_project(
    public_id: str,
    payload: CreatorSubmitRequest,
    identity: Annotated[Identity, Depends(get_identity)],
) -> dict:
    with connection() as conn:
        project = conn.execute(
            "select * from skill_square.creator_projects where public_id = %s and owner_id = %s",
            (public_id, identity.id),
        ).fetchone()
        if not project:
            raise HTTPException(status_code=404, detail="创建项目不存在")
        files = conn.execute(
            """
            select path, text_content, binary_content from skill_square.creator_files
            where project_id = %s order by path
            """,
            (project["id"],),
        ).fetchall()
    if project["revision"] != payload.revision:
        raise HTTPException(status_code=409, detail="项目已更新，请刷新后再提交")
    validation = project.get("validation_summary") or {}
    if project["status"] != "ready" or not validation.get("valid"):
        raise HTTPException(status_code=409, detail="请先修复规范错误再提交审核")
    if any("占位" in message for message in validation.get("warnings", [])):
        raise HTTPException(status_code=409, detail="请先实现模板占位脚本再提交审核")

    archive = _creator_archive_bytes(dict(project), [dict(item) for item in files])
    inspected = inspect_zip(archive)
    submission_public_id = _public_id()
    filename = f"{project['slug']}-{payload.version}.zip"
    try:
        stored = _write_submission_archive(
            submission_public_id,
            filename,
            archive,
            sha256=inspected["artifact_sha256"],
        )
    except ObjectStorageError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    try:
        with connection() as conn:
            with conn.transaction():
                locked = conn.execute(
                    """
                    select * from skill_square.creator_projects
                    where id = %s and owner_id = %s for update
                    """,
                    (project["id"], identity.id),
                ).fetchone()
                if not locked:
                    raise HTTPException(status_code=404, detail="创建项目不存在")
                if locked["revision"] != payload.revision or locked["status"] != "ready":
                    raise HTTPException(status_code=409, detail="项目状态已变化，请刷新后再提交")
                submission = conn.execute(
                    """
                    insert into skill_square.submissions (
                      public_id, submitter_id, title, description, category, license, version,
                      source_type, original_filename, archive_path, archive_storage_provider,
                      archive_bucket, archive_object_key, archive_version_id, artifact_sha256,
                      file_size_bytes, skill_type, status, metadata, scan_summary,
                      submitted_at, creator_project_id
                    ) values (
                      %s, %s, %s, %s, %s, %s, %s, 'zip', %s, %s, %s, %s, %s, %s, %s, %s,
                      %s, 'pending_review', %s::jsonb, %s::jsonb, now(), %s
                    ) returning *
                    """,
                    (
                        submission_public_id, identity.id, locked["display_name"],
                        locked["description"], locked["category"], locked["license"],
                        payload.version, filename, *_storage_columns(stored), inspected["artifact_sha256"],
                        len(archive), inspected["skill_type"], json.dumps(inspected["metadata"], ensure_ascii=False),
                        json.dumps(inspected["scan_summary"], ensure_ascii=False), locked["id"],
                    ),
                ).fetchone()
                bind_ready_object(
                    conn,
                    stored,
                    owner_type="submission",
                    owner_id=submission["id"],
                    owner_public_id=submission["public_id"],
                )
                with conn.cursor() as cursor:
                    cursor.executemany(
                        """
                        insert into skill_square.submission_files
                          (submission_id, path, size_bytes, sha256, media_type,
                           file_kind, file_role, is_executable)
                        values (%s, %s, %s, %s, %s, %s, %s, %s)
                        """,
                        [
                            (
                                submission["id"], item["path"], item["size_bytes"], item["sha256"],
                                item["media_type"], item["file_kind"], item["file_role"],
                                item["is_executable"],
                            )
                            for item in inspected["files"]
                        ],
                    )
                _record_event(
                    conn, submission, identity.id, "submitted", None, "pending_review",
                    payload.comment or "由 Skill 创建器生成制品并提交人工审核",
                    {"creator_project_id": public_id, "project_revision": payload.revision},
                )
                submission = _queue_submission_security(
                    conn,
                    dict(submission),
                    trigger_type="upload",
                    actor_id=identity.id,
                )
                conn.execute(
                    """
                    update skill_square.creator_projects
                    set status = 'submitted', submitted_at = now(), latest_submission_id = %s,
                        revision = revision + 1
                    where id = %s
                    """,
                    (submission["id"], locked["id"]),
                )
                result_project = _creator_project_detail(conn, public_id, identity.id)
    except UniqueViolation as exc:
        _delete_storage_object(stored)
        raise HTTPException(status_code=409, detail="相同内容已经有进行中的审核提交") from exc
    except Exception:
        _delete_storage_object(stored)
        raise
    return {"submission": _submission_payload(submission, inspected["files"]), "project": result_project}


@app.post("/api/creator/projects/{public_id}/validate")
def validate_creator_project(
    public_id: str,
    identity: Annotated[Identity, Depends(get_identity)],
) -> dict:
    with connection() as conn:
        with conn.transaction():
            project = _creator_project_detail(conn, public_id, identity.id)
            if not project:
                raise HTTPException(status_code=404, detail="创建项目不存在")
            if project["status"] in {"submitted", "archived"}:
                raise HTTPException(status_code=409, detail="已送审或归档项目不能重新校验")
            validation = _creator_validation(project, project["files"])
            conn.execute(
                """
                update skill_square.creator_projects
                set status = %s, validation_summary = %s::jsonb, revision = revision + 1
                where id = %s
                """,
                ("ready" if validation["valid"] else "draft", json.dumps(validation, ensure_ascii=False), project["id"]),
            )
            result = _creator_project_detail(conn, public_id, identity.id)
    return result


@app.delete("/api/creator/projects/{public_id}")
def delete_creator_project(
    public_id: str,
    identity: Annotated[Identity, Depends(get_identity)],
) -> dict:
    with connection() as conn:
        with conn.transaction():
            row = conn.execute(
                """
                delete from skill_square.creator_projects
                where public_id = %s and owner_id = %s and status in ('draft', 'ready')
                returning public_id
                """,
                (public_id, identity.id),
            ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="可删除的创建项目不存在")
    return {"deleted": row["public_id"]}


@app.post("/api/submissions/repository", status_code=202)
def submit_repository(payload: RepositorySubmission, identity: Annotated[Identity, Depends(get_identity)]) -> dict:
    public_id = _public_id()
    status = "draft" if payload.save_as_draft else "pending_review"
    try:
        with connection() as conn:
            with conn.transaction():
                row = conn.execute(
                    """
                    insert into skill_square.submissions (
                      public_id, submitter_id, title, description, category, license, version,
                      source_type, source_url, source_subpath, skill_type, status,
                      repository_sync_status, submitted_at
                    ) values (%s, %s, %s, %s, %s, %s, %s, 'repository', %s, %s, 'instruction_only', %s, 'pending',
                      case when %s = 'pending_review' then now() else null end)
                    returning *
                    """,
                    (public_id, identity.id, payload.title, payload.description, payload.category, payload.license, payload.version, str(payload.repository_url), payload.source_subpath, status, status),
                ).fetchone()
                _record_event(
                    conn,
                    row,
                    identity.id,
                    "draft_saved" if status == "draft" else "submitted",
                    None,
                    status,
                    "创建公开仓库提交",
                )
    except UniqueViolation as exc:
        raise HTTPException(status_code=409, detail="该仓库来源已有进行中的提交") from exc
    return _submission_payload(row)


@app.post("/api/submissions/upload", status_code=202)
async def submit_zip(
    identity: Annotated[Identity, Depends(get_identity)],
    archive: UploadFile = File(...),
    title: str = Form(...),
    description: str = Form(""),
    category: str = Form("其他"),
    license: str = Form("未声明"),
    version: str = Form("0.1.0"),
    save_as_draft: bool = Form(False),
) -> dict:
    if not archive.filename or not archive.filename.lower().endswith(".zip"):
        raise HTTPException(status_code=400, detail="只支持 ZIP 文件")
    content = await archive.read(MAX_ARCHIVE_BYTES + 1)
    inspected = inspect_zip(content)
    public_id = _public_id()
    status = "draft" if save_as_draft else "pending_review"
    try:
        stored = _write_submission_archive(
            public_id,
            "original.zip",
            content,
            sha256=inspected["artifact_sha256"],
        )
    except ObjectStorageError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    metadata = inspected["metadata"]
    final_title = title.strip() or metadata.get("name") or archive.filename.removesuffix(".zip")
    try:
        with connection() as conn:
            with conn.transaction():
                row = conn.execute(
                    """
                    insert into skill_square.submissions (
                      public_id, submitter_id, title, description, category, license, version,
                      source_type, original_filename, archive_path, archive_storage_provider,
                      archive_bucket, archive_object_key, archive_version_id, artifact_sha256, file_size_bytes,
                      skill_type, status, metadata, scan_summary, submitted_at
                    ) values (%s, %s, %s, %s, %s, %s, %s, 'zip', %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s::jsonb,
                      case when %s = 'pending_review' then now() else null end)
                    returning *
                    """,
                    (
                        public_id, identity.id, final_title, description, category, license, version,
                        archive.filename, *_storage_columns(stored), inspected["artifact_sha256"], len(content),
                        inspected["skill_type"], status, json.dumps(metadata),
                        json.dumps(inspected["scan_summary"]), status,
                    ),
                ).fetchone()
                bind_ready_object(
                    conn,
                    stored,
                    owner_type="submission",
                    owner_id=row["id"],
                    owner_public_id=row["public_id"],
                )
                with conn.cursor() as cursor:
                    cursor.executemany(
                        """
                        insert into skill_square.submission_files
                          (submission_id, path, size_bytes, sha256, media_type,
                           file_kind, file_role, is_executable)
                        values (%s, %s, %s, %s, %s, %s, %s, %s)
                        """,
                        [
                            (
                                row["id"], f["path"], f["size_bytes"], f["sha256"],
                                f["media_type"], f["file_kind"], f["file_role"],
                                f["is_executable"],
                            )
                            for f in inspected["files"]
                        ],
                    )
                _record_event(
                    conn,
                    row,
                    identity.id,
                    "draft_saved" if status == "draft" else "submitted",
                    None,
                    status,
                    "上传 ZIP 并保存草稿" if status == "draft" else "上传 ZIP 并提交审核",
                    {"artifact_sha256": inspected["artifact_sha256"]},
                )
                row = _queue_submission_security(
                    conn,
                    dict(row),
                    trigger_type="upload",
                    actor_id=identity.id,
                )
    except UniqueViolation as exc:
        _delete_storage_object(stored)
        raise HTTPException(status_code=409, detail="相同 ZIP 已有进行中的提交") from exc
    except Exception:
        _delete_storage_object(stored)
        raise
    return _submission_payload(row, inspected["files"])


@app.get("/api/me/submissions")
def my_submissions(identity: Annotated[Identity, Depends(get_identity)]) -> list[dict]:
    with connection() as conn:
        rows = conn.execute(
            """
            select s.public_id, s.title, s.source_type, coalesce(s.source_url, s.original_filename) as source,
                   s.source_url, s.source_subpath, s.original_filename, s.description, s.category, s.license,
                   s.version, s.status, s.updated_at, s.skill_type, s.revision,
                   s.security_status, s.security_verdict, s.security_risk_level,
                   s.security_policy_version,
                   cp.public_id as creator_project_public_id,
                   latest.decision as latest_review_decision,
                   latest.comment as latest_review_comment,
                   latest.created_at as latest_reviewed_at
            from skill_square.submissions s
            left join skill_square.creator_projects cp on cp.id = s.creator_project_id
            left join lateral (
              select r.decision, r.comment, r.created_at
              from skill_square.reviews r
              where r.submission_id = s.id
              order by r.created_at desc limit 1
            ) latest on true
            where s.submitter_id = %s order by s.updated_at desc
            """,
            (identity.id,),
        ).fetchall()
    return [dict(row) for row in rows]


@app.get("/api/me/submissions/{public_id}")
def my_submission(public_id: str, identity: Annotated[Identity, Depends(get_identity)]) -> dict:
    with connection() as conn:
        payload = _submission_detail(conn, public_id, identity.id)
    if not payload:
        raise HTTPException(status_code=404, detail="提交不存在")
    return payload


@app.get("/api/me/submissions/{public_id}/security-report")
def my_submission_security_report(
    public_id: str,
    identity: Annotated[Identity, Depends(get_identity)],
) -> dict:
    with connection() as conn:
        submission = conn.execute(
            """
            select *
            from skill_square.submissions
            where public_id = %s and submitter_id = %s
            """,
            (public_id, identity.id),
        ).fetchone()
        if not submission:
            raise HTTPException(status_code=404, detail="提交不存在")
        report = load_security_report(
            conn,
            submission_id=submission["id"],
            include_history=True,
        )
    return report or _pending_security_report(dict(submission))


def _security_scan_artifact_response(row: dict) -> StreamingResponse:
    reference = StoredObject(
        provider=row["storage_provider"],
        bucket=row["bucket"],
        object_key=row["object_key"],
        version_id=row["version_id"],
        sha256=row["sha256"],
        size_bytes=row["size_bytes"],
    )
    try:
        content = _object_store().read_bytes(reference, expected_sha256=row["sha256"])
    except ObjectStorageError as exc:
        raise HTTPException(status_code=503, detail="安全报告对象读取失败") from exc
    content_digest = base64.b64encode(bytes.fromhex(row["sha256"])).decode("ascii")
    filename = f"{row['artifact_type']}-{row['sha256'][:12]}.json"
    return StreamingResponse(
        BytesIO(content),
        media_type=row["media_type"],
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Content-Length": str(len(content)),
            "Content-Digest": f"sha-256=:{content_digest}:",
            "Cache-Control": "private, no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


@app.get("/api/me/submissions/{public_id}/security-artifacts/{artifact_type}")
def download_my_security_artifact(
    public_id: str,
    artifact_type: str,
    identity: Annotated[Identity, Depends(get_identity)],
) -> StreamingResponse:
    with connection() as conn:
        row = conn.execute(
            """
            select a.*
            from skill_square.submissions s
            join skill_square.security_scan_runs r on r.id = s.latest_security_scan_run_id
            join skill_square.security_scan_artifacts a on a.scan_run_id = r.id
            where s.public_id = %s and s.submitter_id = %s
              and a.artifact_type = %s
            """,
            (public_id, identity.id, artifact_type),
        ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="安全报告对象不存在")
    return _security_scan_artifact_response(dict(row))


@app.post("/api/me/submissions/{public_id}/attestations/cosign")
async def upload_cosign_attestation(
    public_id: str,
    identity: Annotated[Identity, Depends(get_identity)],
    bundle_file: UploadFile = File(...),
) -> dict:
    bundle_bytes = await bundle_file.read(MAX_COSIGN_BUNDLE_BYTES + 1)
    if len(bundle_bytes) > MAX_COSIGN_BUNDLE_BYTES:
        raise HTTPException(status_code=413, detail="Cosign bundle 不能超过 1 MiB")
    with connection() as conn:
        submission = conn.execute(
            """
            select *
            from skill_square.submissions
            where public_id = %s and submitter_id = %s
            """,
            (public_id, identity.id),
        ).fetchone()
    if not submission:
        raise HTTPException(status_code=404, detail="提交不存在")
    if not submission["artifact_sha256"]:
        raise HTTPException(status_code=409, detail="提交没有固定制品")
    try:
        reference = object_ref_from_row(
            submission,
            prefix="archive",
            legacy_field="archive_path",
            digest_field="artifact_sha256",
            size_field="file_size_bytes",
        )
        artifact = _object_store().read_bytes(
            reference,
            expected_sha256=submission["artifact_sha256"],
        )
        bundle, verification = verify_cosign_bundle(artifact, bundle_bytes)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except ObjectStorageError as exc:
        raise HTTPException(status_code=503, detail="无法读取固定制品") from exc
    bundle_sha256 = hashlib.sha256(bundle_bytes).hexdigest()
    attestation_id = "att_" + secrets.token_urlsafe(18).replace("-", "").replace("_", "")[:24]
    with connection() as conn:
        with conn.transaction():
            row = conn.execute(
                """
                insert into skill_square.security_attestations (
                  public_id, submission_id, artifact_sha256, attestation_type,
                  verification_status, verifier, verifier_version, bundle_sha256,
                  bundle, verified_identity, verified_issuer, verification_summary,
                  failure_code, failure_message, created_by_id, verified_at
                ) values (
                  %s, %s, %s, 'cosign_bundle', %s, %s, %s, %s,
                  %s::jsonb, %s, %s, %s::jsonb, %s, %s, %s,
                  case when %s = 'verified' then now() else null end
                )
                on conflict (submission_id, artifact_sha256, attestation_type) do update
                set public_id = excluded.public_id,
                    verification_status = excluded.verification_status,
                    verifier = excluded.verifier,
                    verifier_version = excluded.verifier_version,
                    bundle_sha256 = excluded.bundle_sha256,
                    bundle = excluded.bundle,
                    verified_identity = excluded.verified_identity,
                    verified_issuer = excluded.verified_issuer,
                    verification_summary = excluded.verification_summary,
                    failure_code = excluded.failure_code,
                    failure_message = excluded.failure_message,
                    created_by_id = excluded.created_by_id,
                    verified_at = excluded.verified_at
                returning *
                """,
                (
                    attestation_id,
                    submission["id"],
                    submission["artifact_sha256"],
                    verification.status,
                    verification.verifier,
                    verification.verifier_version,
                    bundle_sha256,
                    json.dumps(bundle, ensure_ascii=False),
                    verification.identity,
                    verification.issuer,
                    json.dumps(verification.summary, ensure_ascii=False),
                    verification.failure_code,
                    verification.failure_message,
                    identity.id,
                    verification.status,
                ),
            ).fetchone()
    return {
        "attestation_id": row["public_id"],
        "artifact_digest": _digest_label(row["artifact_sha256"]),
        "attestation_type": row["attestation_type"],
        "verification_status": row["verification_status"],
        "verifier": row["verifier"],
        "verifier_version": row["verifier_version"],
        "bundle_digest": _digest_label(row["bundle_sha256"]),
        "verified_identity": row["verified_identity"],
        "verified_issuer": row["verified_issuer"],
        "failure": (
            {"code": row["failure_code"], "message": row["failure_message"]}
            if row["failure_code"]
            else None
        ),
    }


@app.patch("/api/submissions/{public_id}")
def update_submission(
    public_id: str,
    payload: SubmissionUpdate,
    identity: Annotated[Identity, Depends(get_identity)],
) -> dict:
    changes = payload.model_dump(exclude_unset=True)
    if not changes:
        raise HTTPException(status_code=422, detail="没有可保存的修改")
    if "repository_url" in changes and changes["repository_url"] is not None:
        changes["source_url"] = str(changes.pop("repository_url"))
    else:
        changes.pop("repository_url", None)
    old_repository_archive: StoredObject | None = None
    with connection() as conn:
        try:
            with conn.transaction():
                row = conn.execute(
                    """
                    select * from skill_square.submissions
                    where public_id = %s and submitter_id = %s for update
                    """,
                    (public_id, identity.id),
                ).fetchone()
                if not row:
                    raise HTTPException(status_code=404, detail="提交不存在")
                if row["status"] not in {"draft", "changes_requested"}:
                    raise HTTPException(status_code=409, detail="当前状态不允许编辑")
                if row["source_type"] != "repository" and ({"source_url", "source_subpath"} & changes.keys()):
                    raise HTTPException(status_code=422, detail="ZIP 提交不能修改仓库来源")
                allowed = {"title", "description", "category", "license", "version", "source_url", "source_subpath"}
                updates = {key: value for key, value in changes.items() if key in allowed}
                if not updates:
                    raise HTTPException(status_code=422, detail="没有可保存的修改")
                assignments = ", ".join(f"{key} = %s" for key in updates)
                values = list(updates.values())
                updated = conn.execute(
                    f"""
                    update skill_square.submissions
                    set {assignments}, revision = revision + 1
                    where id = %s returning *
                    """,
                    [*values, row["id"]],
                ).fetchone()
                source_changed = row["source_type"] == "repository" and bool({"source_url", "source_subpath"} & updates.keys())
                if source_changed:
                    if row.get("archive_path"):
                        old_repository_archive = _submission_object(dict(row))
                    updated = conn.execute(
                        """
                        update skill_square.submissions
                        set original_filename = null, archive_path = null, artifact_sha256 = null,
                            archive_storage_provider = null, archive_bucket = null,
                            archive_object_key = null, archive_version_id = null,
                            file_size_bytes = null, skill_type = 'instruction_only', metadata = '{}'::jsonb,
                            scan_summary = '{}'::jsonb, source_commit_sha = null, source_ref = null,
                            repository_sync_status = 'pending', repository_sync_error = null,
                            repository_synced_at = null
                        where id = %s returning *
                        """,
                        (row["id"],),
                    ).fetchone()
                    conn.execute("delete from skill_square.submission_files where submission_id = %s", (row["id"],))
                    mark_submission_security_stale(conn, row["id"])
                    updated = conn.execute(
                        "select * from skill_square.submissions where id = %s",
                        (row["id"],),
                    ).fetchone()
                _record_event(
                    conn,
                    updated,
                    identity.id,
                    "updated",
                    row["status"],
                    row["status"],
                    "用户更新提交信息",
                    {"fields": sorted(updates)},
                )
        except UniqueViolation as exc:
            raise HTTPException(status_code=409, detail="该仓库来源已有进行中的提交") from exc
    if old_repository_archive:
        _delete_storage_object(old_repository_archive)
    return _submission_payload(updated)


@app.put("/api/submissions/{public_id}/archive")
async def replace_submission_archive(
    public_id: str,
    identity: Annotated[Identity, Depends(get_identity)],
    archive: UploadFile = File(...),
) -> dict:
    if not archive.filename or not archive.filename.lower().endswith(".zip"):
        raise HTTPException(status_code=400, detail="只支持 ZIP 文件")
    content = await archive.read(MAX_ARCHIVE_BYTES + 1)
    inspected = inspect_zip(content)
    try:
        stored = _write_submission_archive(
            public_id,
            f"revision-{secrets.token_hex(4)}.zip",
            content,
            sha256=inspected["artifact_sha256"],
        )
    except ObjectStorageError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    old_reference: StoredObject | None = None
    try:
        with connection() as conn:
            with conn.transaction():
                row = conn.execute(
                    """
                    select * from skill_square.submissions
                    where public_id = %s and submitter_id = %s for update
                    """,
                    (public_id, identity.id),
                ).fetchone()
                if not row:
                    raise HTTPException(status_code=404, detail="提交不存在")
                if row["source_type"] != "zip":
                    raise HTTPException(status_code=422, detail="只有 ZIP 提交可以替换文件")
                if row["status"] not in {"draft", "changes_requested"}:
                    raise HTTPException(status_code=409, detail="当前状态不允许替换文件")
                if row["archive_path"]:
                    old_reference = _submission_object(dict(row))
                updated = conn.execute(
                    """
                    update skill_square.submissions
                    set original_filename = %s, archive_path = %s,
                        archive_storage_provider = %s, archive_bucket = %s,
                        archive_object_key = %s, archive_version_id = %s, artifact_sha256 = %s,
                        file_size_bytes = %s, skill_type = %s, metadata = %s::jsonb,
                        scan_summary = %s::jsonb, revision = revision + 1
                    where id = %s returning *
                    """,
                    (
                        archive.filename,
                        *_storage_columns(stored),
                        inspected["artifact_sha256"],
                        len(content),
                        inspected["skill_type"],
                        json.dumps(inspected["metadata"]),
                        json.dumps(inspected["scan_summary"]),
                        row["id"],
                    ),
                ).fetchone()
                bind_ready_object(
                    conn,
                    stored,
                    owner_type="submission",
                    owner_id=updated["id"],
                    owner_public_id=updated["public_id"],
                )
                conn.execute("delete from skill_square.submission_files where submission_id = %s", (row["id"],))
                with conn.cursor() as cursor:
                    cursor.executemany(
                        """
                        insert into skill_square.submission_files
                          (submission_id, path, size_bytes, sha256, media_type,
                           file_kind, file_role, is_executable)
                        values (%s, %s, %s, %s, %s, %s, %s, %s)
                        """,
                        [
                            (
                                row["id"], f["path"], f["size_bytes"], f["sha256"],
                                f["media_type"], f["file_kind"], f["file_role"],
                                f["is_executable"],
                            )
                            for f in inspected["files"]
                        ],
                    )
                _record_event(
                    conn,
                    updated,
                    identity.id,
                    "archive_replaced",
                    row["status"],
                    row["status"],
                    "用户替换 ZIP 文件",
                    {"artifact_sha256": inspected["artifact_sha256"]},
                )
                updated = _queue_submission_security(
                    conn,
                    dict(updated),
                    trigger_type="archive_replaced",
                    actor_id=identity.id,
                )
    except UniqueViolation as exc:
        _delete_storage_object(stored)
        raise HTTPException(status_code=409, detail="相同 ZIP 已有进行中的提交") from exc
    except Exception:
        _delete_storage_object(stored)
        raise
    if old_reference and old_reference.reference != stored.reference:
        _delete_storage_object(old_reference)
    return _submission_payload(updated, inspected["files"])


@app.post("/api/submissions/{public_id}/resubmit")
def resubmit_submission(
    public_id: str,
    payload: ActionRequest,
    identity: Annotated[Identity, Depends(get_identity)],
) -> dict:
    with connection() as conn:
        with conn.transaction():
            row = conn.execute(
                """
                select * from skill_square.submissions
                where public_id = %s and submitter_id = %s for update
                """,
                (public_id, identity.id),
            ).fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="提交不存在")
            _require_submission_transition("resubmit", row["status"])
            updated = conn.execute(
                """
                update skill_square.submissions
                set status = 'pending_review', submitted_at = now(), reviewed_at = null,
                    revision = revision + 1
                where id = %s returning *
                """,
                (row["id"],),
            ).fetchone()
            _record_event(
                conn,
                updated,
                identity.id,
                "resubmitted" if row["status"] == "changes_requested" else "submitted",
                row["status"],
                "pending_review",
                payload.comment or "用户提交人工审核",
            )
            if updated.get("artifact_sha256"):
                updated = _queue_submission_security(
                    conn,
                    dict(updated),
                    trigger_type="resubmitted",
                    actor_id=identity.id,
                )
    return _submission_payload(updated)


@app.post("/api/submissions/{public_id}/withdraw")
def withdraw_submission(
    public_id: str,
    payload: ActionRequest,
    identity: Annotated[Identity, Depends(get_identity)],
) -> dict:
    with connection() as conn:
        with conn.transaction():
            row = conn.execute(
                """
                select * from skill_square.submissions
                where public_id = %s and submitter_id = %s for update
                """,
                (public_id, identity.id),
            ).fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="提交不存在")
            _require_submission_transition("withdraw", row["status"])
            if row["source_type"] == "repository" and row.get("repository_sync_status") == "syncing":
                raise HTTPException(status_code=409, detail="仓库正在同步，请等待完成后再撤回")
            updated = conn.execute(
                """
                update skill_square.submissions
                set status = 'withdrawn', revision = revision + 1
                where id = %s returning *
                """,
                (row["id"],),
            ).fetchone()
            _record_event(
                conn,
                updated,
                identity.id,
                "withdrawn",
                "pending_review",
                "withdrawn",
                payload.comment or "用户主动撤回",
            )
    return _submission_payload(updated)


@app.delete("/api/submissions/{public_id}")
def delete_submission(public_id: str, identity: Annotated[Identity, Depends(get_identity)]) -> dict:
    archive_reference: StoredObject | None = None
    with connection() as conn:
        with conn.transaction():
            row = conn.execute(
                """
                select * from skill_square.submissions
                where public_id = %s and submitter_id = %s for update
                """,
                (public_id, identity.id),
            ).fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="提交不存在")
            if row["status"] != "draft":
                raise HTTPException(status_code=409, detail="只有草稿可以删除")
            if row["archive_path"]:
                archive_reference = _submission_object(dict(row))
            _record_event(conn, row, identity.id, "deleted", "draft", None, "用户删除草稿")
            conn.execute("delete from skill_square.submissions where id = %s", (row["id"],))
    if archive_reference:
        _delete_storage_object(archive_reference)
    return {"deleted": True, "public_id": public_id}


@app.get("/api/admin/submissions")
def admin_queue(
    _: Annotated[Identity, Depends(require_admin)],
    status: str | None = Query(default=None),
    q: str | None = Query(default=None, max_length=100),
    source_type: Literal["repository", "zip"] | None = Query(default=None),
    skill_type: Literal["instruction_only", "resource_enhanced", "scripted"] | None = Query(default=None),
    repository_sync_status: Literal["pending", "syncing", "synced", "failed"] | None = Query(default=None),
) -> list[dict]:
    selected_status = status or "pending_review"
    if selected_status not in SUBMISSION_STATUSES:
        raise HTTPException(status_code=422, detail="无效的提交状态")
    clauses = ["s.status = %s"]
    params: list[object] = [selected_status]
    if q and q.strip():
        clauses.append("(s.title ilike %s or s.public_id ilike %s or u.display_name ilike %s)")
        keyword = f"%{q.strip()}%"
        params.extend([keyword, keyword, keyword])
    if source_type:
        clauses.append("s.source_type = %s")
        params.append(source_type)
    if skill_type:
        clauses.append("s.skill_type = %s")
        params.append(skill_type)
    if repository_sync_status:
        clauses.append("s.repository_sync_status = %s")
        params.append(repository_sync_status)
    where = " and ".join(clauses)
    with connection() as conn:
        rows = conn.execute(
            f"""
            select s.*, u.email as submitter_email, u.display_name as submitter_name
            from skill_square.submissions s join skill_square.app_users u on u.id = s.submitter_id
            where {where}
            order by coalesce(s.submitted_at, s.updated_at) asc, s.id
            """,
            params,
        ).fetchall()
    return [_submission_payload(row) for row in rows]


@app.get("/api/admin/submissions/stats")
def admin_submission_stats(_: Annotated[Identity, Depends(require_admin)]) -> dict:
    counts = {status: 0 for status in SUBMISSION_STATUSES}
    with connection() as conn:
        rows = conn.execute(
            "select status, count(*)::integer as count from skill_square.submissions group by status"
        ).fetchall()
    for row in rows:
        counts[row["status"]] = row["count"]
    counts["all"] = sum(counts.values())
    return counts


@app.get("/api/admin/submissions/notifications")
def admin_submission_notifications(
    admin: Annotated[Identity, Depends(require_admin)],
) -> dict:
    unread = {status: 0 for status in ADMIN_QUEUE_STATUSES}
    with connection() as conn:
        rows = conn.execute(
            """
            select s.status, count(*)::integer as count
            from skill_square.submissions s
            left join skill_square.admin_submission_reads r
              on r.submission_id = s.id and r.admin_id = %s
            where s.status = any(%s)
              and (r.seen_updated_at is null or s.updated_at > r.seen_updated_at)
            group by s.status
            """,
            (admin.id, list(ADMIN_QUEUE_STATUSES)),
        ).fetchall()
    for row in rows:
        unread[row["status"]] = row["count"]
    return {"unread": unread, "total_unread": sum(unread.values())}


@app.post("/api/admin/submissions/{status}/mark-read")
def mark_admin_queue_read(
    status: str,
    payload: AdminQueueReadRequest,
    admin: Annotated[Identity, Depends(require_admin)],
) -> dict:
    if status not in ADMIN_QUEUE_STATUSES:
        raise HTTPException(status_code=422, detail="无效的审核队列状态")
    marked = 0
    with connection() as conn:
        with conn.transaction():
            for item in payload.items:
                cursor = conn.execute(
                    """
                    insert into skill_square.admin_submission_reads
                      (admin_id, submission_id, seen_updated_at, seen_at)
                    select %s, s.id, least(s.updated_at, %s), now()
                    from skill_square.submissions s
                    where s.public_id = %s and s.status = %s
                    on conflict (admin_id, submission_id) do update
                    set seen_updated_at = greatest(
                          skill_square.admin_submission_reads.seen_updated_at,
                          excluded.seen_updated_at
                        ),
                        seen_at = now()
                    """,
                    (admin.id, item.updated_at, item.public_id, status),
                )
                marked += max(cursor.rowcount, 0)
    return {"status": status, "marked": marked}


@app.get("/api/admin/submissions/{public_id}")
def admin_submission(public_id: str, _: Annotated[Identity, Depends(require_admin)]) -> dict:
    with connection() as conn:
        payload = _submission_detail(conn, public_id)
    if not payload:
        raise HTTPException(status_code=404, detail="提交不存在")
    return payload


@app.get("/api/admin/submissions/{public_id}/security-report")
def admin_submission_security_report(
    public_id: str,
    _: Annotated[Identity, Depends(require_admin)],
) -> dict:
    with connection() as conn:
        submission = conn.execute(
            "select * from skill_square.submissions where public_id = %s",
            (public_id,),
        ).fetchone()
        if not submission:
            raise HTTPException(status_code=404, detail="提交不存在")
        report = load_security_report(
            conn,
            submission_id=submission["id"],
            include_history=True,
        )
    return report or _pending_security_report(dict(submission))


@app.get("/api/admin/submissions/{public_id}/security-artifacts/{artifact_type}")
def download_admin_security_artifact(
    public_id: str,
    artifact_type: str,
    _: Annotated[Identity, Depends(require_admin)],
) -> StreamingResponse:
    with connection() as conn:
        row = conn.execute(
            """
            select a.*
            from skill_square.submissions s
            join skill_square.security_scan_runs r on r.id = s.latest_security_scan_run_id
            join skill_square.security_scan_artifacts a on a.scan_run_id = r.id
            where s.public_id = %s and a.artifact_type = %s
            """,
            (public_id, artifact_type),
        ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="安全报告对象不存在")
    return _security_scan_artifact_response(dict(row))


@app.post("/api/admin/submissions/{public_id}/security-rescan", status_code=202)
def admin_rescan_submission(
    public_id: str,
    admin: Annotated[Identity, Depends(require_admin)],
) -> dict:
    with connection() as conn:
        with conn.transaction():
            submission = conn.execute(
                "select * from skill_square.submissions where public_id = %s for update",
                (public_id,),
            ).fetchone()
            if not submission:
                raise HTTPException(status_code=404, detail="提交不存在")
            updated = _queue_submission_security(
                conn,
                dict(submission),
                trigger_type="admin_rescan",
                actor_id=admin.id,
                rescan=True,
            )
            report = load_security_report(
                conn,
                submission_id=submission["id"],
                include_history=True,
            )
    return report or _pending_security_report(updated)


@app.get("/api/admin/security/health")
def admin_security_health(
    _: Annotated[Identity, Depends(require_admin)],
) -> dict:
    rules_path = PROJECT_ROOT / "backend" / "security_rules" / "skill-square.yml"
    configured = {
        item.strip()
        for item in os.getenv(
            "SKILL_SQUARE_SECURITY_ENABLED_SCANNERS",
            "clamav,gitleaks,semgrep,osv-scanner,syft",
        ).split(",")
        if item.strip()
    }
    with connection() as conn:
        queue = conn.execute(
            """
            select
              count(*) filter (where status = 'queued') as queued,
              count(*) filter (where status = 'running') as running,
              count(*) filter (where status = 'failed') as failed,
              min(next_attempt_at) filter (where status = 'queued') as oldest_due_at
            from skill_square.security_scan_jobs
            """
        ).fetchone()
        latest = conn.execute(
            """
            select max(completed_at) as last_completed_at,
                   count(*) filter (
                     where status = 'completed' and completed_at > now() - interval '24 hours'
                   ) as completed_24h,
                   count(*) filter (
                     where status = 'failed' and completed_at > now() - interval '24 hours'
                   ) as failed_24h
            from skill_square.security_scan_runs
            """
        ).fetchone()
    scanners = [
        {
            "scanner": "skill-square-archive",
            "status": "ready",
            "version": "1.0.0",
        },
        *[
        cached_scanner_health(
            scanner,
            str(rules_path),
            int(time.time() // 30),
        )
        for scanner in sorted(configured)
        if scanner != "skill-square-archive"
        ],
    ]
    required = {
        item.strip()
        for item in os.getenv("SKILL_SQUARE_SECURITY_REQUIRED_SCANNERS", "").split(",")
        if item.strip()
    }
    if os.getenv("SKILL_SQUARE_ENV", "development").strip().lower() == "production":
        required |= {
            "clamav",
            "gitleaks",
            "semgrep",
            "osv-scanner",
            "syft",
            "skill-square-archive",
        }
    ready_scanners = {
        item["scanner"] for item in scanners if item["status"] == "ready"
    }
    unavailable_required = sorted(required - ready_scanners)
    return {
        "status": "degraded" if unavailable_required else "ready",
        "policy_version": SECURITY_POLICY_VERSION,
        "required_scanners": sorted(required),
        "unavailable_required_scanners": unavailable_required,
        "queue": dict(queue),
        "activity": dict(latest),
        "scanners": scanners,
    }


@app.post("/api/admin/submissions/{public_id}/dynamic-analysis", status_code=202)
def request_dynamic_analysis(
    public_id: str,
    admin: Annotated[Identity, Depends(require_admin)],
    required_isolation: Literal["container", "microvm_class"] = "container",
) -> dict:
    with connection() as conn:
        with conn.transaction():
            submission = conn.execute(
                "select * from skill_square.submissions where public_id = %s for update",
                (public_id,),
            ).fetchone()
            if not submission:
                raise HTTPException(status_code=404, detail="提交不存在")
            if not submission["artifact_sha256"]:
                raise HTTPException(status_code=409, detail="提交没有固定制品")
            request_id = "dyn_" + secrets.token_urlsafe(18).replace("-", "").replace("_", "")[:24]
            row = conn.execute(
                """
                insert into skill_square.security_dynamic_analysis_requests (
                  public_id, submission_id, artifact_sha256, required_isolation,
                  policy_version, requested_by_id
                ) values (%s, %s, %s, %s, %s, %s)
                on conflict (submission_id, artifact_sha256) do update
                set required_isolation = excluded.required_isolation,
                    status = case
                      when skill_square.security_dynamic_analysis_requests.status in ('completed', 'failed', 'cancelled')
                      then 'requested'
                      else skill_square.security_dynamic_analysis_requests.status
                    end,
                    result_summary = case
                      when skill_square.security_dynamic_analysis_requests.status in ('completed', 'failed', 'cancelled')
                      then '{}'::jsonb
                      else skill_square.security_dynamic_analysis_requests.result_summary
                    end,
                    failure_code = null, failure_message = null,
                    completed_at = case
                      when skill_square.security_dynamic_analysis_requests.status in ('completed', 'failed', 'cancelled')
                      then null
                      else skill_square.security_dynamic_analysis_requests.completed_at
                    end
                returning *
                """,
                (
                    request_id,
                    submission["id"],
                    submission["artifact_sha256"],
                    required_isolation,
                    SECURITY_POLICY_VERSION,
                    admin.id,
                ),
            ).fetchone()
    return {
        "request_id": row["public_id"],
        "status": row["status"],
        "runner": row["runner"],
        "required_isolation": row["required_isolation"],
        "artifact_digest": _digest_label(row["artifact_sha256"]),
        "execution_policy": "default-deny",
        "note": "仅 OpenSandbox 服务身份可领取；Square API 不直接执行 Skill。",
    }


def _mark_repository_sync_failed(submission_id: int, admin_id: int, message: str) -> None:
    """Release a sync lease after any fetch or persistence failure."""
    safe_message = message[:1000]
    with connection() as conn:
        with conn.transaction():
            failed = conn.execute(
                """
                update skill_square.submissions
                set repository_sync_status = 'failed', repository_sync_error = %s,
                    revision = revision + 1
                where id = %s and repository_sync_status = 'syncing'
                returning *
                """,
                (safe_message, submission_id),
            ).fetchone()
            if failed:
                _record_event(
                    conn, failed, admin_id, "repository_sync_failed",
                    failed["status"], failed["status"], safe_message,
                )


@app.post("/api/admin/submissions/{public_id}/sync-repository")
def sync_repository_submission(
    public_id: str,
    admin: Annotated[Identity, Depends(require_admin)],
) -> dict:
    with connection() as conn:
        with conn.transaction():
            row = conn.execute(
                "select * from skill_square.submissions where public_id = %s for update",
                (public_id,),
            ).fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="提交不存在")
            if row["source_type"] != "repository":
                raise HTTPException(status_code=422, detail="只有公开仓库提交需要同步")
            if row["status"] != "pending_review":
                raise HTTPException(status_code=409, detail="只有待审核仓库提交可以同步")
            if row.get("repository_sync_status") == "syncing":
                raise HTTPException(status_code=409, detail="该仓库正在由其他审核员同步")
            syncing = conn.execute(
                """
                update skill_square.submissions
                set repository_sync_status = 'syncing', repository_sync_error = null,
                    revision = revision + 1
                where id = %s returning *
                """,
                (row["id"],),
            ).fetchone()
            _record_event(
                conn, syncing, admin.id, "repository_sync_started",
                row["status"], row["status"], "开始拉取公开仓库并固定 commit",
                {"repository_url": row["source_url"], "source_subpath": row.get("source_subpath")},
            )

    try:
        materialized = materialize_github_repository(row["source_url"], row.get("source_subpath"))
    except Exception as exc:
        if isinstance(exc, RepositorySyncError):
            message = str(exc)
            status_code = 422
        elif isinstance(exc, HTTPException):
            message = str(exc.detail)
            status_code = exc.status_code
        else:
            message = "仓库同步发生未预期错误，请稍后重试"
            status_code = 502
        _mark_repository_sync_failed(row["id"], admin.id, message)
        raise HTTPException(status_code=status_code, detail=message) from exc

    content = materialized["content"]
    inspected = materialized["inspected"]
    commit_sha = materialized["source_commit_sha"]
    filename = f'{inspected["metadata"]["name"]}-{commit_sha[:12]}.zip'
    try:
        stored = _write_submission_archive(
            public_id,
            filename,
            content,
            sha256=inspected["artifact_sha256"],
        )
    except ObjectStorageError as exc:
        _mark_repository_sync_failed(row["id"], admin.id, str(exc))
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    old_archive_reference = _submission_object(dict(row)) if row.get("archive_path") else None
    try:
        with connection() as conn:
            with conn.transaction():
                locked = conn.execute(
                    "select * from skill_square.submissions where id = %s for update",
                    (row["id"],),
                ).fetchone()
                if not locked or locked["status"] != "pending_review" or locked["repository_sync_status"] != "syncing":
                    raise HTTPException(status_code=409, detail="提交状态已变化，本次同步结果未写入")
                updated = conn.execute(
                    """
                    update skill_square.submissions
                    set source_url = %s, source_subpath = %s, source_commit_sha = %s, source_ref = %s,
                        original_filename = %s, archive_path = %s, artifact_sha256 = %s,
                        archive_storage_provider = %s, archive_bucket = %s,
                        archive_object_key = %s, archive_version_id = %s,
                        file_size_bytes = %s, skill_type = %s, metadata = %s::jsonb,
                        scan_summary = %s::jsonb, repository_sync_status = 'synced',
                        repository_sync_error = null, repository_synced_at = now(), revision = revision + 1
                    where id = %s returning *
                    """,
                    (
                        materialized["repository_url"], materialized["source_subpath"], commit_sha,
                        materialized["source_ref"], filename, stored.reference, inspected["artifact_sha256"],
                        stored.provider, stored.bucket, stored.object_key, stored.version_id,
                        len(content), inspected["skill_type"], json.dumps(inspected["metadata"], ensure_ascii=False),
                        json.dumps(inspected["scan_summary"], ensure_ascii=False), row["id"],
                    ),
                ).fetchone()
                bind_ready_object(
                    conn,
                    stored,
                    owner_type="submission",
                    owner_id=updated["id"],
                    owner_public_id=updated["public_id"],
                )
                conn.execute("delete from skill_square.submission_files where submission_id = %s", (row["id"],))
                with conn.cursor() as cursor:
                    cursor.executemany(
                        """
                        insert into skill_square.submission_files
                          (submission_id, path, size_bytes, sha256, media_type,
                           file_kind, file_role, is_executable)
                        values (%s, %s, %s, %s, %s, %s, %s, %s)
                        """,
                        [
                            (
                                row["id"], item["path"], item["size_bytes"], item["sha256"],
                                item["media_type"], item["file_kind"], item["file_role"],
                                item["is_executable"],
                            )
                            for item in inspected["files"]
                        ],
                    )
                _record_event(
                    conn, updated, admin.id, "repository_synced",
                    row["status"], row["status"], "仓库已固定为可审核的不可变候选制品",
                    {
                        "source_commit_sha": commit_sha,
                        "source_ref": materialized["source_ref"],
                        "source_subpath": materialized["source_subpath"],
                        "artifact_sha256": inspected["artifact_sha256"],
                    },
                )
                updated = _queue_submission_security(
                    conn,
                    dict(updated),
                    trigger_type="repository_synced",
                    actor_id=admin.id,
                )
                result = _submission_detail(conn, public_id)
    except UniqueViolation as exc:
        _delete_storage_object(stored)
        _mark_repository_sync_failed(row["id"], admin.id, "该仓库子目录已存在进行中的提交")
        raise HTTPException(status_code=409, detail="该仓库子目录已存在进行中的提交") from exc
    except Exception as exc:
        _delete_storage_object(stored)
        try:
            _mark_repository_sync_failed(row["id"], admin.id, "同步制品写入失败，请重试")
        except Exception:
            # Preserve the original persistence error even if failure bookkeeping is unavailable.
            pass
        raise
    if old_archive_reference and old_archive_reference.reference != stored.reference:
        _delete_storage_object(old_archive_reference)
    return result


@app.post("/api/admin/submissions/{public_id}/review")
def review_submission(public_id: str, payload: ReviewRequest, admin: Annotated[Identity, Depends(require_admin)]) -> dict:
    comment = payload.comment.strip()
    if not comment:
        raise HTTPException(status_code=422, detail="请填写审核意见")
    target_status = {"approve": "approved", "reject": "rejected", "request_changes": "changes_requested"}[payload.decision]
    publication_tracker: dict[str, StoredObject] = {}
    try:
        with connection() as conn:
            with conn.transaction():
                row = conn.execute("select * from skill_square.submissions where public_id = %s for update", (public_id,)).fetchone()
                if not row:
                    raise HTTPException(status_code=404, detail="提交不存在")
                _require_submission_transition(payload.decision, row["status"])
                script_approval = (
                    payload.script_runtime_approval.model_dump()
                    if payload.script_runtime_approval is not None
                    else None
                )
                if payload.decision != "approve" and script_approval is not None:
                    raise HTTPException(status_code=422, detail="只有批准发布时可以提交脚本运行授权")
                if payload.decision == "approve":
                    try:
                        assert_submission_security_approvable(dict(row))
                    except SecurityPolicyError as exc:
                        raise HTTPException(status_code=409, detail=str(exc)) from exc
                artifact_version = (
                    _publish_submission_artifact(
                        conn,
                        row,
                        script_runtime_approval=script_approval,
                        reviewed_by_id=admin.id,
                        reviewed_by_public_id=admin.public_id,
                        publication_tracker=publication_tracker,
                    )
                    if payload.decision == "approve"
                    else None
                )
                updated = conn.execute(
                    """
                    update skill_square.submissions
                    set status = %s, reviewed_at = now(),
                        published_at = case when %s = 'approved' then now() else published_at end
                    where id = %s returning *
                    """,
                    (target_status, target_status, row["id"]),
                ).fetchone()
                conn.execute(
                    "insert into skill_square.reviews (submission_id, reviewer_id, decision, comment) values (%s, %s, %s, %s)",
                    (row["id"], admin.id, payload.decision, comment),
                )
                _record_event(
                    conn,
                    updated,
                    admin.id,
                    {
                        "approve": "approved",
                        "reject": "rejected",
                        "request_changes": "changes_requested",
                    }[payload.decision],
                    "pending_review",
                    target_status,
                    comment,
                    (
                        {
                            "artifact_version_id": artifact_version["public_id"],
                            "runtime_policy": artifact_version["runtime_policy"],
                            "install_policy": artifact_version.get("install_policy", "install_allowed"),
                            "content_mode": artifact_version.get("content_mode", "instruction_only"),
                            "execution_policy": artifact_version.get("execution_policy", "not_applicable"),
                            "execution_profile_id": artifact_version.get("execution_profile_id"),
                            "script_runtime_approval": bool(script_approval),
                        }
                        if artifact_version
                        else {}
                    ),
                )
    except UniqueViolation as exc:
        _record_failed_publication(publication_tracker, exc)
        raise HTTPException(status_code=409, detail="该 Skill 版本已发布，版本号必须保持唯一") from exc
    except Exception as exc:
        _record_failed_publication(publication_tracker, exc)
        raise
    return _submission_payload(updated)


@app.post("/api/admin/submissions/{public_id}/unpublish")
def unpublish_submission(
    public_id: str,
    payload: ActionRequest,
    admin: Annotated[Identity, Depends(require_admin)],
) -> dict:
    comment = payload.comment.strip()
    if not comment:
        raise HTTPException(status_code=422, detail="请填写下架原因")
    with connection() as conn:
        with conn.transaction():
            row = conn.execute(
                "select * from skill_square.submissions where public_id = %s for update",
                (public_id,),
            ).fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="提交不存在")
            _require_submission_transition("unpublish", row["status"])
            updated = conn.execute(
                """
                update skill_square.submissions
                set status = 'unpublished', unpublished_at = now(), revision = revision + 1
                where id = %s returning *
                """,
                (row["id"],),
            ).fetchone()
            conn.execute(
                """
                update skill_square.skill_artifact_versions
                set distribution_status = 'unpublished', unpublished_at = now()
                where submission_id = %s
                """,
                (row["id"],),
            )
            _record_event(conn, updated, admin.id, "unpublished", "approved", "unpublished", comment)
    return _submission_payload(updated)


@app.post("/api/admin/submissions/{public_id}/restore")
def restore_submission(
    public_id: str,
    payload: ActionRequest,
    admin: Annotated[Identity, Depends(require_admin)],
) -> dict:
    try:
        with connection() as conn:
            with conn.transaction():
                row = conn.execute(
                    "select * from skill_square.submissions where public_id = %s for update",
                    (public_id,),
                ).fetchone()
                if not row:
                    raise HTTPException(status_code=404, detail="提交不存在")
                _require_submission_transition("restore", row["status"])
                try:
                    assert_submission_security_approvable(dict(row))
                except SecurityPolicyError as exc:
                    raise HTTPException(status_code=409, detail=str(exc)) from exc
                updated = conn.execute(
                    """
                    update skill_square.submissions
                    set status = 'approved', unpublished_at = null, published_at = now(),
                        revision = revision + 1
                    where id = %s returning *
                    """,
                    (row["id"],),
                ).fetchone()
                artifact = conn.execute(
                    "select revocation_status from skill_square.skill_artifact_versions where submission_id = %s for update",
                    (row["id"],),
                ).fetchone()
                if not artifact:
                    raise HTTPException(status_code=409, detail="历史提交没有不可变制品版本，不能恢复发布")
                if artifact["revocation_status"] != "active":
                    raise HTTPException(status_code=409, detail="安全撤销或制品受损的版本不能恢复发布")
                conn.execute(
                    """
                    update skill_square.skill_artifact_versions
                    set distribution_status = 'published', unpublished_at = null, published_at = now()
                    where submission_id = %s
                    """,
                    (row["id"],),
                )
                _record_event(
                    conn,
                    updated,
                    admin.id,
                    "restored",
                    "unpublished",
                    "approved",
                    payload.comment or "管理员恢复发布",
                )
    except UniqueViolation as exc:
        raise HTTPException(status_code=409, detail="相同来源已有已发布或进行中的提交") from exc
    return _submission_payload(updated)
