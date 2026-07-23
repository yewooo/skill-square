from __future__ import annotations

import hashlib
import os
import re
import secrets
import shutil
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, BinaryIO, ContextManager, Iterator, Mapping, Protocol
from urllib.parse import urlparse


S3_SCHEME = "s3"
LOCAL_PROVIDER = "local"
S3_PROVIDER = "s3"
_SAFE_FILENAME = re.compile(r"[^A-Za-z0-9._-]+")


class ObjectStorageError(RuntimeError):
    pass


class ObjectStoreProtocol(Protocol):
    def stat(self, reference: StoredObject | str, *, expected_sha256: str = "") -> StoredObject: ...
    def open_stream(self, reference: StoredObject | str) -> ContextManager[BinaryIO]: ...
    def download_to_path(self, reference: StoredObject | str, destination: Path) -> StoredObject: ...
    def delete(self, reference: StoredObject | str) -> None: ...
    def presign_get(self, reference: StoredObject, *, expires_seconds: int = 60) -> str: ...


@dataclass(frozen=True)
class StoredObject:
    provider: str
    bucket: str
    object_key: str
    version_id: str = ""
    sha256: str = ""
    size_bytes: int | None = None

    @property
    def reference(self) -> str:
        if self.provider == S3_PROVIDER:
            return f"s3://{self.bucket}/{self.object_key}"
        return self.object_key

    def database_values(self) -> tuple[str, str, str, str, str]:
        return self.reference, self.provider, self.bucket, self.object_key, self.version_id


@dataclass(frozen=True)
class ObjectStoreSettings:
    backend: str
    endpoint_url: str
    region: str
    access_key: str
    secret_key: str
    submissions_bucket: str
    artifacts_bucket: str
    environment: str = "development"

    @classmethod
    def from_env(
        cls,
        *,
        credential_profile: str = "application",
    ) -> ObjectStoreSettings:
        if credential_profile not in {"application", "security_worker"}:
            raise ObjectStorageError("未知的对象存储凭据配置")
        environment = os.getenv("SKILL_SQUARE_ENV", "development").strip().lower()
        if environment not in {"development", "test", "production"}:
            raise ObjectStorageError("SKILL_SQUARE_ENV 只支持 development/test/production")
        backend = os.getenv("SKILL_SQUARE_OBJECT_STORAGE_BACKEND", "local").strip().lower()
        if backend not in {LOCAL_PROVIDER, "minio", S3_PROVIDER}:
            raise ObjectStorageError("SKILL_SQUARE_OBJECT_STORAGE_BACKEND 只支持 local/minio/s3")
        if backend in {"minio", S3_PROVIDER}:
            backend = S3_PROVIDER
        application_access_key = os.getenv("SKILL_SQUARE_MINIO_ACCESS_KEY", "").strip()
        application_secret_key = os.getenv("SKILL_SQUARE_MINIO_SECRET_KEY", "").strip()
        if credential_profile == "security_worker":
            worker_access_key = os.getenv("SKILL_SQUARE_WORKER_MINIO_ACCESS_KEY", "").strip()
            worker_secret_key = os.getenv("SKILL_SQUARE_WORKER_MINIO_SECRET_KEY", "").strip()
            if environment == "production" and (not worker_access_key or not worker_secret_key):
                raise ObjectStorageError("生产环境必须配置独立的安全扫描 Worker MinIO 凭据")
            access_key = worker_access_key or application_access_key
            secret_key = worker_secret_key or application_secret_key
            if (
                environment == "production"
                and access_key == application_access_key
                and secret_key == application_secret_key
            ):
                raise ObjectStorageError("生产环境安全扫描 Worker 不得复用 API MinIO 凭据")
        else:
            access_key = application_access_key
            secret_key = application_secret_key
        settings = cls(
            backend=backend,
            endpoint_url=os.getenv("SKILL_SQUARE_OBJECT_STORAGE_ENDPOINT", "").strip(),
            region=os.getenv("SKILL_SQUARE_OBJECT_STORAGE_REGION", "us-east-1").strip() or "us-east-1",
            access_key=access_key,
            secret_key=secret_key,
            submissions_bucket=os.getenv(
                "SKILL_SQUARE_OBJECT_STORAGE_SUBMISSIONS_BUCKET",
                "skill-square-submissions",
            ).strip(),
            artifacts_bucket=os.getenv(
                "SKILL_SQUARE_OBJECT_STORAGE_ARTIFACTS_BUCKET",
                "skill-square-artifacts",
            ).strip(),
            environment=environment,
        )
        if settings.environment == "production" and settings.backend != S3_PROVIDER:
            raise ObjectStorageError("生产环境必须显式配置 minio/s3 对象存储，禁止回退本地目录")
        if settings.backend == S3_PROVIDER:
            settings._validate_s3()
        return settings

    def _validate_s3(self) -> None:
        endpoint = urlparse(self.endpoint_url)
        if endpoint.scheme not in {"http", "https"} or not endpoint.netloc:
            raise ObjectStorageError("对象存储 endpoint 必须是完整的 http/https 地址")
        if not self.access_key or not self.secret_key:
            raise ObjectStorageError("对象存储应用账号未配置")
        for bucket in (self.submissions_bucket, self.artifacts_bucket):
            if not bucket or not re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", bucket):
                raise ObjectStorageError(f"对象存储 Bucket 名称无效：{bucket!r}")
        if self.submissions_bucket == self.artifacts_bucket:
            raise ObjectStorageError("待审核与正式制品必须使用不同 Bucket")


class SkillSquareObjectStore:
    """Write to the configured backend while retaining read compatibility for local rows."""

    def __init__(self, project_root: Path, settings: ObjectStoreSettings | None = None) -> None:
        self.project_root = project_root.resolve()
        self.settings = settings or ObjectStoreSettings.from_env()
        self._s3_client: Any | None = None

    @property
    def backend(self) -> str:
        return self.settings.backend

    def ensure_ready(self, *, buckets: tuple[str, ...] | None = None) -> None:
        if self.backend == LOCAL_PROVIDER:
            (self.project_root / "storage" / "submissions").mkdir(parents=True, exist_ok=True)
            (self.project_root / "storage" / "artifacts").mkdir(parents=True, exist_ok=True)
            (self.project_root / "storage" / "security").mkdir(parents=True, exist_ok=True)
            return
        client = self._client()
        for bucket in buckets or (self.settings.submissions_bucket, self.settings.artifacts_bucket):
            try:
                client.head_bucket(Bucket=bucket)
                versioning = client.get_bucket_versioning(Bucket=bucket)
                if versioning.get("Status") != "Enabled":
                    raise ObjectStorageError(f"对象存储 Bucket 未开启版本控制：{bucket}")
            except Exception as exc:  # boto exception types are deliberately kept behind the adapter.
                if isinstance(exc, ObjectStorageError):
                    raise
                raise ObjectStorageError(f"对象存储 Bucket 不可用：{bucket}") from exc

    def put_submission(
        self,
        public_id: str,
        filename: str,
        content: bytes,
        *,
        sha256: str,
    ) -> StoredObject:
        safe_name = _safe_filename(filename)
        if self.backend == LOCAL_PROVIDER:
            relative = PurePosixPath("storage", "submissions", public_id, safe_name).as_posix()
            self._atomic_local_write(relative, content)
            return StoredObject(LOCAL_PROVIDER, "", relative, sha256=sha256, size_bytes=len(content))
        key = PurePosixPath("submissions", public_id, safe_name).as_posix()
        return self._put_s3(self.settings.submissions_bucket, key, content, sha256)

    def put_artifact(self, content: bytes, *, sha256: str) -> StoredObject:
        if self.backend == LOCAL_PROVIDER:
            relative = PurePosixPath("storage", "artifacts", sha256[:2], f"{sha256}.zip").as_posix()
            destination = self._local_path(relative)
            if destination.is_file():
                self._verify_digest(destination.read_bytes(), sha256)
            else:
                self._atomic_local_write(relative, content)
            return StoredObject(LOCAL_PROVIDER, "", relative, sha256=sha256, size_bytes=len(content))
        key = PurePosixPath("sha256", sha256[:2], f"{sha256}.zip").as_posix()
        return self._put_s3(self.settings.artifacts_bucket, key, content, sha256, immutable=True)

    def put_security_report(
        self,
        scan_run_public_id: str,
        artifact_type: str,
        content: bytes,
        *,
        sha256: str,
        media_type: str = "application/json",
    ) -> StoredObject:
        safe_run = _safe_filename(scan_run_public_id)
        safe_type = _safe_filename(artifact_type)
        suffix = ".json" if "json" in media_type else ".bin"
        if self.backend == LOCAL_PROVIDER:
            relative = PurePosixPath(
                "storage",
                "security",
                safe_run,
                f"{safe_type}-{sha256}{suffix}",
            ).as_posix()
            destination = self._local_path(relative)
            if destination.is_file():
                self._verify_digest(destination.read_bytes(), sha256)
            else:
                self._atomic_local_write(relative, content)
            return StoredObject(
                LOCAL_PROVIDER,
                "",
                relative,
                sha256=sha256,
                size_bytes=len(content),
            )
        key = PurePosixPath(
            "security",
            safe_run,
            f"{safe_type}-{sha256}{suffix}",
        ).as_posix()
        return self._put_s3(
            self.settings.submissions_bucket,
            key,
            content,
            sha256,
            immutable=True,
            content_type=media_type,
        )

    def put_submission_from_path(
        self,
        public_id: str,
        filename: str,
        source: Path,
        *,
        sha256: str = "",
    ) -> StoredObject:
        digest, size = _file_digest(source)
        if sha256 and digest != sha256:
            raise ObjectStorageError("上传源文件 SHA-256 校验失败")
        safe_name = _safe_filename(filename)
        if self.backend == LOCAL_PROVIDER:
            relative = PurePosixPath("storage", "submissions", public_id, safe_name).as_posix()
            self._atomic_local_copy(relative, source)
            return StoredObject(LOCAL_PROVIDER, "", relative, sha256=digest, size_bytes=size)
        key = PurePosixPath("submissions", public_id, safe_name).as_posix()
        return self._upload_s3_path(self.settings.submissions_bucket, key, source, digest, size)

    def put_artifact_from_path(self, source: Path, *, sha256: str = "") -> StoredObject:
        digest, size = _file_digest(source)
        if sha256 and digest != sha256:
            raise ObjectStorageError("上传源文件 SHA-256 校验失败")
        if self.backend == LOCAL_PROVIDER:
            relative = PurePosixPath("storage", "artifacts", digest[:2], f"{digest}.zip").as_posix()
            destination = self._local_path(relative)
            if destination.is_file():
                existing_digest, existing_size = _file_digest(destination)
                if existing_digest != digest or existing_size != size:
                    raise ObjectStorageError("内容寻址制品发生摘要冲突")
            else:
                self._atomic_local_copy(relative, source)
            return StoredObject(LOCAL_PROVIDER, "", relative, sha256=digest, size_bytes=size)
        key = PurePosixPath("sha256", digest[:2], f"{digest}.zip").as_posix()
        return self._upload_s3_path(
            self.settings.artifacts_bucket,
            key,
            source,
            digest,
            size,
            immutable=True,
        )

    def read_bytes(self, reference: StoredObject | str, *, expected_sha256: str = "") -> bytes:
        location = _coerce_reference(reference)
        expected_sha256 = expected_sha256 or location.sha256
        if location.provider == LOCAL_PROVIDER:
            path = self._local_path(location.object_key)
            if not path.is_file():
                raise ObjectStorageError("本地制品不存在")
            content = path.read_bytes()
        else:
            self._assert_known_bucket(location.bucket)
            try:
                response = self._client().get_object(
                    Bucket=location.bucket,
                    Key=location.object_key,
                    **({"VersionId": location.version_id} if location.version_id else {}),
                )
                body = response["Body"]
                try:
                    content = body.read()
                finally:
                    body.close()
            except Exception as exc:
                raise ObjectStorageError("对象存储制品读取失败") from exc
        if expected_sha256:
            self._verify_digest(content, expected_sha256)
        return content

    @contextmanager
    def open_stream(self, reference: StoredObject | str) -> Iterator[BinaryIO]:
        location = _coerce_reference(reference)
        if location.provider == LOCAL_PROVIDER:
            path = self._local_path(location.object_key)
            if not path.is_file():
                raise ObjectStorageError("本地制品不存在")
            with path.open("rb") as stream:
                yield stream
            return
        self._assert_known_bucket(location.bucket)
        try:
            response = self._client().get_object(
                Bucket=location.bucket,
                Key=location.object_key,
                **({"VersionId": location.version_id} if location.version_id else {}),
            )
            body = response["Body"]
        except Exception as exc:
            raise ObjectStorageError("对象存储流读取失败") from exc
        try:
            yield body
        finally:
            body.close()

    def download_to_path(
        self,
        reference: StoredObject | str,
        destination: Path,
    ) -> StoredObject:
        location = _coerce_reference(reference)
        destination = destination.resolve()
        destination.parent.mkdir(parents=True, exist_ok=True)
        temporary = destination.with_name(f".{destination.name}.{secrets.token_hex(4)}.tmp")
        digest = hashlib.sha256()
        size = 0
        try:
            with self.open_stream(location) as source, temporary.open("wb") as target:
                while chunk := source.read(1024 * 1024):
                    target.write(chunk)
                    digest.update(chunk)
                    size += len(chunk)
                target.flush()
                os.fsync(target.fileno())
            actual = digest.hexdigest()
            if location.sha256 and actual != location.sha256:
                raise ObjectStorageError("下载对象 SHA-256 校验失败")
            if location.size_bytes is not None and size != location.size_bytes:
                raise ObjectStorageError("下载对象大小校验失败")
            os.replace(temporary, destination)
        finally:
            temporary.unlink(missing_ok=True)
        return StoredObject(
            location.provider,
            location.bucket,
            location.object_key,
            location.version_id,
            actual,
            size,
        )

    def delete(self, reference: StoredObject | str) -> None:
        if not reference:
            return
        location = _coerce_reference(reference)
        if location.provider == LOCAL_PROVIDER:
            path = self._local_path(location.object_key)
            path.unlink(missing_ok=True)
            self._prune_empty_parents(path.parent)
            return
        self._assert_known_bucket(location.bucket)
        if location.bucket == self.settings.artifacts_bucket:
            raise ObjectStorageError("正式制品 Bucket 禁止由业务代码删除")
        try:
            self._client().delete_object(Bucket=location.bucket, Key=location.object_key)
        except Exception as exc:
            raise ObjectStorageError("对象存储制品删除失败") from exc

    def describe(self, reference: str) -> StoredObject:
        return parse_reference(reference)

    def stat(self, reference: StoredObject | str, *, expected_sha256: str = "") -> StoredObject:
        """Resolve the current object version without downloading its body."""
        location = _coerce_reference(reference)
        expected_sha256 = expected_sha256 or location.sha256
        if location.provider == LOCAL_PROVIDER:
            path = self._local_path(location.object_key)
            if not path.is_file():
                raise ObjectStorageError("本地制品不存在")
            if expected_sha256:
                self._verify_digest(path.read_bytes(), expected_sha256)
            return location

        self._assert_known_bucket(location.bucket)
        try:
            response = self._client().head_object(
                Bucket=location.bucket,
                Key=location.object_key,
                **({"VersionId": location.version_id} if location.version_id else {}),
            )
        except Exception as exc:
            raise ObjectStorageError("对象存储制品信息读取失败") from exc
        metadata_digest = str((response.get("Metadata") or {}).get("sha256") or "")
        if expected_sha256 and metadata_digest != expected_sha256:
            raise ObjectStorageError("对象 SHA-256 元数据校验失败")
        return StoredObject(
            S3_PROVIDER,
            location.bucket,
            location.object_key,
            str(response.get("VersionId") or ""),
            expected_sha256 or metadata_digest,
            int(response.get("ContentLength")) if response.get("ContentLength") is not None else None,
        )

    def presign_get(self, reference: StoredObject, *, expires_seconds: int = 60) -> str:
        if reference.provider != S3_PROVIDER or not reference.version_id:
            raise ObjectStorageError("短期下载地址要求带 Version ID 的 S3 对象引用")
        self._assert_known_bucket(reference.bucket)
        if not 1 <= expires_seconds <= 900:
            raise ObjectStorageError("短期下载地址有效期必须在 1 到 900 秒之间")
        try:
            return str(
                self._client().generate_presigned_url(
                    "get_object",
                    Params={
                        "Bucket": reference.bucket,
                        "Key": reference.object_key,
                        "VersionId": reference.version_id,
                    },
                    ExpiresIn=expires_seconds,
                )
            )
        except Exception as exc:
            raise ObjectStorageError("对象存储短期下载地址生成失败") from exc

    def _put_s3(
        self,
        bucket: str,
        key: str,
        content: bytes,
        sha256: str,
        *,
        immutable: bool = False,
        content_type: str = "application/zip",
    ) -> StoredObject:
        self._verify_digest(content, sha256)
        client = self._client()
        if immutable:
            try:
                head = client.head_object(Bucket=bucket, Key=key)
            except Exception:
                head = None
            if head is not None:
                metadata_digest = str((head.get("Metadata") or {}).get("sha256") or "")
                if int(head.get("ContentLength") or -1) != len(content) or metadata_digest != sha256:
                    raise ObjectStorageError("内容寻址制品发生摘要冲突")
                return StoredObject(
                    S3_PROVIDER, bucket, key, str(head.get("VersionId") or ""), sha256, len(content)
                )
        try:
            result = client.put_object(
                Bucket=bucket,
                Key=key,
                Body=content,
                ContentLength=len(content),
                ContentType=content_type,
                Metadata={"sha256": sha256},
            )
        except Exception as exc:
            raise ObjectStorageError("对象存储制品写入失败") from exc
        return StoredObject(
            S3_PROVIDER, bucket, key, str(result.get("VersionId") or ""), sha256, len(content)
        )

    def _upload_s3_path(
        self,
        bucket: str,
        key: str,
        source: Path,
        sha256: str,
        size: int,
        *,
        immutable: bool = False,
    ) -> StoredObject:
        client = self._client()
        if immutable:
            try:
                head = client.head_object(Bucket=bucket, Key=key)
            except Exception:
                head = None
            if head is not None:
                if (
                    int(head.get("ContentLength") or -1) != size
                    or str((head.get("Metadata") or {}).get("sha256") or "") != sha256
                ):
                    raise ObjectStorageError("内容寻址制品发生摘要冲突")
                return StoredObject(
                    S3_PROVIDER,
                    bucket,
                    key,
                    str(head.get("VersionId") or ""),
                    sha256,
                    size,
                )
        try:
            client.upload_file(
                str(source),
                bucket,
                key,
                ExtraArgs={"ContentType": "application/octet-stream", "Metadata": {"sha256": sha256}},
            )
            return self.stat(StoredObject(S3_PROVIDER, bucket, key, sha256=sha256, size_bytes=size))
        except ObjectStorageError:
            raise
        except Exception as exc:
            raise ObjectStorageError("对象存储流式上传失败") from exc

    def _client(self) -> Any:
        if self._s3_client is not None:
            return self._s3_client
        try:
            import boto3
            from botocore.config import Config
        except ImportError as exc:
            raise ObjectStorageError("MinIO 模式需要安装 boto3") from exc
        endpoint = urlparse(self.settings.endpoint_url)
        config_kwargs: dict[str, Any] = {
            "signature_version": "s3v4",
            "s3": {"addressing_style": "path"},
        }
        if endpoint.hostname in {"127.0.0.1", "localhost", "minio"}:
            config_kwargs["proxies"] = {}
        self._s3_client = boto3.client(
            "s3",
            endpoint_url=self.settings.endpoint_url,
            aws_access_key_id=self.settings.access_key,
            aws_secret_access_key=self.settings.secret_key,
            region_name=self.settings.region,
            config=Config(**config_kwargs),
        )
        return self._s3_client

    def _local_path(self, relative: str) -> Path:
        path = (self.project_root / relative).resolve()
        if path == self.project_root or self.project_root not in path.parents:
            raise ObjectStorageError("本地对象路径越界")
        return path

    def _atomic_local_write(self, relative: str, content: bytes) -> None:
        destination = self._local_path(relative)
        destination.parent.mkdir(parents=True, exist_ok=True)
        temporary = destination.with_name(f".{destination.name}.{secrets.token_hex(4)}.tmp")
        try:
            with temporary.open("wb") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, destination)
        finally:
            temporary.unlink(missing_ok=True)

    def _atomic_local_copy(self, relative: str, source: Path) -> None:
        destination = self._local_path(relative)
        destination.parent.mkdir(parents=True, exist_ok=True)
        temporary = destination.with_name(f".{destination.name}.{secrets.token_hex(4)}.tmp")
        try:
            with source.open("rb") as input_stream, temporary.open("wb") as output_stream:
                shutil.copyfileobj(input_stream, output_stream, length=1024 * 1024)
                output_stream.flush()
                os.fsync(output_stream.fileno())
            os.replace(temporary, destination)
        finally:
            temporary.unlink(missing_ok=True)

    def _prune_empty_parents(self, directory: Path) -> None:
        storage_root = (self.project_root / "storage").resolve()
        current = directory.resolve()
        while current != storage_root and storage_root in current.parents:
            try:
                current.rmdir()
            except OSError:
                break
            current = current.parent

    def _assert_known_bucket(self, bucket: str) -> None:
        if bucket not in {self.settings.submissions_bucket, self.settings.artifacts_bucket}:
            raise ObjectStorageError("对象引用不属于 Skill Square Bucket")

    @staticmethod
    def _verify_digest(content: bytes, expected_sha256: str) -> None:
        actual = hashlib.sha256(content).hexdigest()
        if actual != expected_sha256:
            raise ObjectStorageError("对象 SHA-256 校验失败")


def parse_reference(reference: str) -> StoredObject:
    text = str(reference or "").strip()
    if not text:
        raise ObjectStorageError("对象引用为空")
    parsed = urlparse(text)
    if parsed.scheme:
        if parsed.scheme != S3_SCHEME or not parsed.netloc or not parsed.path.strip("/"):
            raise ObjectStorageError("对象引用格式无效")
        return StoredObject(S3_PROVIDER, parsed.netloc, parsed.path.lstrip("/"))
    normalized = PurePosixPath(text.replace("\\", "/"))
    if normalized.is_absolute() or any(part in {"", ".", ".."} for part in normalized.parts):
        raise ObjectStorageError("本地对象引用格式无效")
    return StoredObject(LOCAL_PROVIDER, "", normalized.as_posix())


def object_ref_from_row(
    row: Mapping[str, Any],
    *,
    prefix: str,
    legacy_field: str,
    digest_field: str = "",
    size_field: str = "",
) -> StoredObject:
    """Build the authoritative object reference from structured database columns."""
    provider = str(row.get(f"{prefix}_storage_provider") or "").strip()
    digest = str(row.get(digest_field) or "") if digest_field else ""
    raw_size = row.get(size_field) if size_field else None
    size = int(raw_size) if raw_size is not None else None
    if provider:
        object_key = str(row.get(f"{prefix}_object_key") or "").strip()
        bucket = str(row.get(f"{prefix}_bucket") or "").strip()
        version_id = str(row.get(f"{prefix}_version_id") or "").strip()
        if provider == S3_PROVIDER and (not bucket or not object_key or not version_id):
            raise ObjectStorageError("S3 对象数据库引用缺少 bucket/key/version_id")
        if provider == LOCAL_PROVIDER and not object_key:
            object_key = str(row.get(legacy_field) or "").strip()
        if provider not in {LOCAL_PROVIDER, S3_PROVIDER} or not object_key:
            raise ObjectStorageError("对象数据库引用无效")
        return StoredObject(provider, bucket, object_key, version_id, digest, size)

    legacy = parse_reference(str(row.get(legacy_field) or ""))
    return StoredObject(
        legacy.provider,
        legacy.bucket,
        legacy.object_key,
        legacy.version_id,
        digest,
        size,
    )


def _coerce_reference(reference: StoredObject | str) -> StoredObject:
    return reference if isinstance(reference, StoredObject) else parse_reference(reference)


def _safe_filename(value: str) -> str:
    name = Path(str(value or "object.zip")).name
    safe = _SAFE_FILENAME.sub("-", name).strip("-.")
    if not safe:
        safe = "object.zip"
    if not safe.lower().endswith(".zip"):
        safe = f"{safe}.zip"
    return safe[:180]


def _file_digest(path: Path) -> tuple[str, int]:
    if not path.is_file():
        raise ObjectStorageError("上传源文件不存在")
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


__all__ = [
    "ObjectStorageError",
    "ObjectStoreSettings",
    "ObjectStoreProtocol",
    "SkillSquareObjectStore",
    "StoredObject",
    "object_ref_from_row",
    "parse_reference",
]
