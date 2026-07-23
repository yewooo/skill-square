import hashlib
import json
import mimetypes
import os
import re
import stat
import tempfile
import unicodedata
from io import BytesIO
from pathlib import Path, PurePosixPath
from typing import Any
from zipfile import BadZipFile, ZipFile, ZipInfo

import yaml
from fastapi import HTTPException


MAX_ARCHIVE_BYTES = 20 * 1024 * 1024
MAX_UNCOMPRESSED_BYTES = 25 * 1024 * 1024
MAX_FILES = 200
MAX_SINGLE_FILE_BYTES = 10 * 1024 * 1024
MAX_DIRECTORY_DEPTH = 12
MAX_PATH_BYTES = 240
MAX_SEGMENT_BYTES = 100
MAX_COMPRESSION_RATIO = 100
MAX_FRONTMATTER_BYTES = 64 * 1024
SCRIPT_SUFFIXES = {".py", ".js", ".mjs", ".cjs", ".ts", ".sh", ".bash", ".zsh"}
DEPENDENCY_FILES = {"requirements.txt", "package.json", "pyproject.toml", "poetry.lock", "package-lock.json"}
SKILL_NAME_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
SCRIPT_ENTRYPOINT_ID_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
SCRIPT_RUNTIME_SUFFIXES = {
    "python-3.11": {".py"},
    "python-3.12": {".py"},
    "node-22": {".js", ".mjs", ".cjs"},
}
SCRIPT_APPROVAL_REVISION = "script_review_v1"
DANGEROUS_COMMAND_PATTERNS = (
    re.compile(r"\brm\s+(?:-[a-z]*r[a-z]*f[a-z]*|-[a-z]*f[a-z]*r[a-z]*)\b", re.IGNORECASE),
    re.compile(
        r"\b(?:curl|wget)\b[^\n|]{0,500}\|\s*(?:/usr/bin/env\s+)?(?:ba|da|z|k)?sh\b",
        re.IGNORECASE,
    ),
)


def _archive_error(message: str, status_code: int = 400) -> HTTPException:
    return HTTPException(status_code=status_code, detail=message)


def _contains_control(value: str) -> bool:
    return any(ord(character) < 32 or ord(character) == 127 for character in value)


def _normalize_zip_path(raw_path: str) -> tuple[str, str, tuple[str, ...]]:
    if not raw_path or "\x00" in raw_path or _contains_control(raw_path):
        raise _archive_error("压缩包路径包含空字节或控制字符")
    path = raw_path.replace("\\", "/")
    if path.startswith("/") or re.match(r"^[A-Za-z]:", path):
        raise _archive_error(f"不安全的绝对路径：{raw_path}")
    is_directory = path.endswith("/")
    trimmed = path[:-1] if is_directory else path
    raw_parts = trimmed.split("/")
    if not trimmed or any(part in {"", ".", ".."} for part in raw_parts):
        raise _archive_error(f"不安全的压缩包路径：{raw_path}")
    if len(raw_parts) > MAX_DIRECTORY_DEPTH:
        raise _archive_error(f"路径目录深度超过 {MAX_DIRECTORY_DEPTH} 层：{raw_path}")
    parts = tuple(unicodedata.normalize("NFC", part) for part in raw_parts)
    if any(len(part.encode("utf-8")) > MAX_SEGMENT_BYTES for part in parts):
        raise _archive_error(f"路径片段超过 {MAX_SEGMENT_BYTES} 字节：{raw_path}")
    normalized = "/".join(parts)
    if len(normalized.encode("utf-8")) > MAX_PATH_BYTES:
        raise _archive_error(f"路径超过 {MAX_PATH_BYTES} 字节：{raw_path}")
    comparison_key = normalized.casefold()
    return normalized, comparison_key, parts


def _validate_entry_type(info: ZipInfo) -> None:
    if info.flag_bits & 0x1:
        raise _archive_error("不支持加密 ZIP")
    mode = info.external_attr >> 16
    if not mode or stat.S_IFMT(mode) == 0:
        return
    if stat.S_ISLNK(mode):
        raise _archive_error(f"不支持符号链接：{info.filename}")
    if info.is_dir() and not stat.S_ISDIR(mode):
        raise _archive_error(f"目录类型声明异常：{info.filename}")
    if not info.is_dir() and not stat.S_ISREG(mode):
        raise _archive_error(f"仅允许普通文件，已拒绝链接、设备或特殊文件：{info.filename}")


def _file_kind(path: str) -> str:
    lowered = path.lower()
    name = PurePosixPath(path).name.lower()
    if name == "skill.md":
        return "skill"
    if "/scripts/" in f"/{lowered}" or PurePosixPath(path).suffix.lower() in SCRIPT_SUFFIXES:
        return "script"
    if "/references/" in f"/{lowered}":
        return "reference"
    if "/assets/" in f"/{lowered}":
        return "asset"
    if name in DEPENDENCY_FILES:
        return "dependency"
    return "other"


def _media_type(path: str) -> str:
    suffix = PurePosixPath(path).suffix.casefold()
    explicit = {
        ".md": "text/markdown",
        ".txt": "text/plain",
        ".yaml": "application/yaml",
        ".yml": "application/yaml",
        ".json": "application/json",
        ".py": "text/x-python",
        ".js": "text/javascript",
        ".ts": "text/typescript",
        ".sh": "text/x-shellscript",
    }
    return explicit.get(suffix) or mimetypes.guess_type(path)[0] or "application/octet-stream"


def _parse_frontmatter(content: bytes) -> dict[str, Any]:
    if len(content) > MAX_SINGLE_FILE_BYTES:
        raise _archive_error("SKILL.md 超过单文件大小限制")
    text = content.decode("utf-8", errors="strict")
    if not text.startswith("---"):
        raise _archive_error("SKILL.md 缺少 YAML frontmatter")
    closing = text.find("\n---", 3, MAX_FRONTMATTER_BYTES)
    if closing < 0:
        raise _archive_error("SKILL.md frontmatter 未正确闭合或超过 64 KiB")
    try:
        data = yaml.safe_load(text[3:closing]) or {}
    except yaml.YAMLError as exc:
        raise _archive_error("SKILL.md frontmatter 不是有效 YAML") from exc
    if not isinstance(data, dict):
        raise _archive_error("SKILL.md frontmatter 必须是对象")
    name = data.get("name")
    description = data.get("description")
    if not isinstance(name, str) or not SKILL_NAME_RE.fullmatch(name):
        raise _archive_error("SKILL.md name 必须使用小写字母、数字和单个连字符")
    if not isinstance(description, str) or not description.strip():
        raise _archive_error("SKILL.md description 不能为空")
    return data


def _canonical_value(value: Any) -> Any:
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, float):
        raise ValueError("规范化 manifest 不允许浮点数")
    if isinstance(value, list):
        return [_canonical_value(item) for item in value]
    if isinstance(value, dict):
        if not all(isinstance(key, str) for key in value):
            raise ValueError("manifest 键必须是字符串")
        return {key: _canonical_value(value[key]) for key in sorted(value)}
    return str(value)


def canonical_json_bytes(value: dict[str, Any]) -> bytes:
    """RFC 8785-compatible subset used by manifests (objects, arrays, strings, booleans and integers)."""
    normalized = _canonical_value(value)
    return json.dumps(normalized, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _tool_hints(metadata: dict[str, Any]) -> tuple[list[str], list[str]]:
    raw = metadata.get("allowed-tools", [])
    if isinstance(raw, str):
        raw_hints = [part for part in re.split(r"[\s,]+", raw.strip()) if part]
    elif isinstance(raw, list):
        raw_hints = [str(item).strip() for item in raw if str(item).strip()]
    else:
        raw_hints = []
    return raw_hints, sorted({hint.casefold().replace("_", "-") for hint in raw_hints})


def _declared_script_execution(
    metadata: dict[str, Any],
    files: list[dict[str, Any]],
    package_root: str,
) -> dict[str, Any]:
    """Normalize the untrusted scripted-Skill declaration from SKILL.md metadata.

    The declaration only identifies reviewed entrypoints. It never carries an
    arbitrary command string: Agent owns the argv template for every runtime.
    """

    extension_metadata = metadata.get("metadata") or {}
    if not isinstance(extension_metadata, dict):
        raise _archive_error("SKILL.md metadata 必须是对象")
    platform_metadata = (
        extension_metadata.get("skill_square")
        or extension_metadata.get("skill-square")
        or {}
    )
    if not isinstance(platform_metadata, dict):
        raise _archive_error("SKILL.md metadata.skill_square 必须是对象")
    execution = platform_metadata.get("execution") or {}
    if not execution:
        return {"schema_version": "1.0", "entrypoints": []}
    if not isinstance(execution, dict):
        raise _archive_error("SKILL.md metadata.skill_square.execution 必须是对象")
    unknown = set(execution) - {"entrypoints", "network", "secrets"}
    if unknown:
        raise _archive_error(f"脚本执行声明包含未知字段：{', '.join(sorted(unknown))}")
    raw_entrypoints = execution.get("entrypoints") or []
    if not isinstance(raw_entrypoints, list) or not 1 <= len(raw_entrypoints) <= 8:
        raise _archive_error("脚本执行声明 entrypoints 必须包含 1 到 8 个入口")
    known_files = {str(item["path"]): item for item in files}
    normalized: list[dict[str, Any]] = []
    used_ids: set[str] = set()
    used_paths: set[str] = set()
    for raw in raw_entrypoints:
        if not isinstance(raw, dict):
            raise _archive_error("每个脚本入口必须是对象")
        if set(raw) - {"id", "path", "runtime", "description"}:
            raise _archive_error("脚本入口只允许 id、path、runtime、description 字段")
        entrypoint_id = str(raw.get("id") or "").strip()
        runtime = str(raw.get("runtime") or "").strip().lower()
        description = str(raw.get("description") or "").strip()
        if not SCRIPT_ENTRYPOINT_ID_RE.fullmatch(entrypoint_id):
            raise _archive_error("脚本入口 id 必须使用小写字母、数字和单个连字符")
        if entrypoint_id in used_ids:
            raise _archive_error(f"脚本入口 id 重复：{entrypoint_id}")
        if runtime not in SCRIPT_RUNTIME_SUFFIXES:
            raise _archive_error(f"脚本入口 runtime 不受支持：{runtime}")
        declared_path, _, _ = _normalize_zip_path(str(raw.get("path") or ""))
        archive_path = f"{package_root}/{declared_path}" if package_root else declared_path
        file_row = known_files.get(archive_path)
        if not file_row or file_row.get("file_kind") != "script":
            raise _archive_error(f"脚本入口不存在或不是脚本文件：{declared_path}")
        if PurePosixPath(declared_path).suffix.casefold() not in SCRIPT_RUNTIME_SUFFIXES[runtime]:
            raise _archive_error(f"脚本入口扩展名与 runtime 不匹配：{declared_path}")
        if archive_path in used_paths:
            raise _archive_error(f"同一个脚本文件不能重复声明入口：{declared_path}")
        if not description or len(description) > 300:
            raise _archive_error("脚本入口 description 必须为 1 到 300 个字符")
        used_ids.add(entrypoint_id)
        used_paths.add(archive_path)
        normalized.append(
            {
                "id": entrypoint_id,
                "path": archive_path,
                "runtime": runtime,
                "description": description,
                "file_sha256": str(file_row["sha256"]),
            }
        )
    secrets = execution.get("secrets") or []
    if not isinstance(secrets, list) or any(not isinstance(item, str) for item in secrets):
        raise _archive_error("脚本执行声明 secrets 必须是字符串数组")
    secret_names = sorted({item.strip() for item in secrets if item.strip()})
    if any(not re.fullmatch(r"[a-z][a-z0-9_.-]{0,63}", item) for item in secret_names):
        raise _archive_error("脚本执行声明包含无效 Secret 逻辑名称")
    return {
        "schema_version": "1.0",
        "entrypoints": normalized,
        "network_requested": bool(execution.get("network", False)),
        "secret_names": secret_names,
    }


def inspect_zip(content: bytes) -> dict[str, Any]:
    if not content:
        raise _archive_error("ZIP 不能为空")
    if len(content) > MAX_ARCHIVE_BYTES:
        raise _archive_error("ZIP 超过 20 MiB", 413)
    try:
        archive = ZipFile(BytesIO(content))
    except BadZipFile as exc:
        raise _archive_error("文件不是有效 ZIP") from exc

    with archive:
        infos = archive.infolist()
        file_infos = [info for info in infos if not info.is_dir()]
        if not file_infos or len(file_infos) > MAX_FILES:
            raise _archive_error(f"ZIP 文件数量必须在 1 到 {MAX_FILES} 之间")
        total_uncompressed = sum(info.file_size for info in file_infos)
        total_compressed = sum(info.compress_size for info in file_infos)
        if total_uncompressed > MAX_UNCOMPRESSED_BYTES:
            raise _archive_error("ZIP 解压后超过 25 MiB")
        if total_compressed == 0 or total_uncompressed / total_compressed > MAX_COMPRESSION_RATIO:
            raise _archive_error("压缩包总压缩比超过 100:1")

        seen_paths: set[str] = set()
        explicit_files: set[str] = set()
        explicit_directories: set[str] = set()
        normalized_by_info: dict[int, str] = {}
        for info in infos:
            _validate_entry_type(info)
            normalized, comparison_key, parts = _normalize_zip_path(info.filename)
            if comparison_key in seen_paths:
                raise _archive_error(f"Unicode/大小写归一化后出现重复路径：{info.filename}")
            seen_paths.add(comparison_key)
            normalized_by_info[id(info)] = normalized
            parents = {"/".join(part.casefold() for part in parts[:index]) for index in range(1, len(parts))}
            if info.is_dir():
                if comparison_key in explicit_files or any(item.startswith(f"{comparison_key}/") for item in explicit_files):
                    raise _archive_error(f"文件与目录冲突：{info.filename}")
                explicit_directories.add(comparison_key)
            else:
                if comparison_key in explicit_directories or any(item.startswith(f"{comparison_key}/") for item in explicit_files):
                    raise _archive_error(f"文件与目录冲突：{info.filename}")
                if any(parent in explicit_files for parent in parents):
                    raise _archive_error(f"文件与目录冲突：{info.filename}")
                explicit_files.add(comparison_key)
            if not info.is_dir():
                if info.file_size > MAX_SINGLE_FILE_BYTES:
                    raise _archive_error(f"单文件超过 10 MiB：{info.filename}")
                if info.file_size and info.compress_size == 0:
                    raise _archive_error(f"异常压缩大小：{info.filename}")
                if info.compress_size and info.file_size / info.compress_size > MAX_COMPRESSION_RATIO:
                    raise _archive_error(f"单文件压缩比超过 100:1：{info.filename}")

        corrupt = archive.testzip()
        if corrupt:
            raise _archive_error(f"ZIP CRC 校验失败：{corrupt}")

        files: list[dict[str, Any]] = []
        skill_candidates: list[tuple[str, bytes]] = []
        script_bodies: list[str] = []
        dependencies: list[str] = []
        for info in file_infos:
            path = normalized_by_info[id(info)]
            body = archive.read(info)
            kind = _file_kind(path)
            files.append(
                {
                    "path": path,
                    "normalized_path": path.casefold(),
                    "size_bytes": info.file_size,
                    "sha256": hashlib.sha256(body).hexdigest(),
                    "media_type": _media_type(path),
                    "file_kind": kind,
                    "is_executable": kind == "script",
                }
            )
            if PurePosixPath(path).name.casefold() == "skill.md":
                skill_candidates.append((path, body))
            if kind == "script":
                script_bodies.append(body[:200_000].decode("utf-8", errors="ignore"))
            if kind == "dependency":
                dependencies.extend(line.strip() for line in body.decode("utf-8", errors="ignore").splitlines() if line.strip())

    if len(skill_candidates) != 1:
        raise _archive_error("ZIP 必须且只能包含一个 SKILL.md")
    entrypoint, skill_body = skill_candidates[0]
    entrypoint_parts = PurePosixPath(entrypoint).parts
    if len(entrypoint_parts) > 2:
        raise _archive_error("SKILL.md 必须位于 ZIP 根目录或唯一的顶层包目录")
    if len(entrypoint_parts) == 2:
        package_root = entrypoint_parts[0]
        if any(PurePosixPath(item["path"]).parts[0].casefold() != package_root.casefold() for item in files):
            raise _archive_error("使用顶层包目录时，ZIP 不能同时包含其他根路径")
    else:
        package_root = ""
    metadata = _parse_frontmatter(skill_body)

    script_execution = _declared_script_execution(metadata, files, package_root)
    combined_scripts = "\n".join(script_bodies).lower()
    network_access = any(token in combined_scripts for token in ("requests.", "httpx.", "urllib", "fetch(", "axios"))
    shell_access = any(token in combined_scripts for token in ("subprocess", "os.system", "shell=true", "child_process"))
    env_access = any(token in combined_scripts for token in ("os.environ", "getenv(", "process.env"))
    dangerous_commands = sum(
        len(pattern.findall(combined_scripts))
        for pattern in DANGEROUS_COMMAND_PATTERNS
    )
    counts = {kind: sum(1 for item in files if item["file_kind"] == kind) for kind in ("script", "reference", "asset")}
    if counts["script"]:
        skill_type = "scripted"
        runtime_policy = "script_execution_blocked"
    elif counts["reference"] or counts["asset"]:
        skill_type = "resource_enhanced"
        runtime_policy = "resources_read_only_allowed"
    else:
        skill_type = "instruction_only"
        runtime_policy = "instruction_only_allowed"
    raw_hints, normalized_hints = _tool_hints(metadata)
    requested_capabilities = {
        "direct_network_egress": network_access or bool(script_execution.get("network_requested")),
        "shell_execution": shell_access,
        "secret_names": list(script_execution.get("secret_names") or []),
        "mcp_provider_hints": [],
    }
    return {
        "files": files,
        "metadata": metadata,
        "entrypoint": entrypoint,
        "package_root": package_root,
        "declared_tool_hints_raw": raw_hints,
        "declared_tool_hints": normalized_hints,
        "requested_capabilities": requested_capabilities,
        "runtime_policy": runtime_policy,
        "skill_type": skill_type,
        "script_execution": script_execution,
        "scan_summary": {
            "skill_md": True,
            "entrypoint": entrypoint,
            "package_root": package_root,
            "file_count": len(files),
            "script_count": counts["script"],
            "reference_count": counts["reference"],
            "asset_count": counts["asset"],
            "network_access": "review" if network_access else "none_detected",
            "shell_access": shell_access,
            "env_vars": 1 if env_access else 0,
            "dangerous_commands": dangerous_commands,
            "dependencies": dependencies[:30],
            "script_entrypoints": script_execution.get("entrypoints", []),
            "script_network_requested": bool(script_execution.get("network_requested")),
            "script_secret_names": list(script_execution.get("secret_names") or []),
        },
        "artifact_sha256": hashlib.sha256(content).hexdigest(),
    }


def build_normalized_manifest(
    inspected: dict[str, Any], *, skill_id: str, artifact_version_id: str, version: str, license_name: str,
    script_runtime_approval: dict[str, Any] | None = None,
) -> dict[str, Any]:
    metadata = inspected["metadata"]
    dependencies = inspected["scan_summary"].get("dependencies", [])
    runtime_policy = inspected["runtime_policy"]
    script_execution = dict(inspected.get("script_execution") or {})
    if inspected["skill_type"] == "scripted" and script_runtime_approval:
        approved_ids = list(script_runtime_approval.get("approved_entrypoint_ids") or [])
        declared_by_id = {
            str(item.get("id") or ""): item
            for item in script_execution.get("entrypoints", [])
            if isinstance(item, dict)
        }
        if not approved_ids or len(set(approved_ids)) != len(approved_ids):
            raise _archive_error("脚本批准必须选择至少一个且不重复的固定入口", 422)
        if any(item not in declared_by_id for item in approved_ids):
            raise _archive_error("脚本批准包含未声明的入口", 422)
        environment_digest = str(script_runtime_approval.get("environment_digest") or "")
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", environment_digest):
            raise _archive_error("脚本批准必须绑定有效 environment_digest", 422)
        capabilities = inspected["requested_capabilities"]
        if (
            capabilities.get("direct_network_egress")
            or capabilities.get("shell_execution")
            or capabilities.get("secret_names")
        ):
            raise _archive_error("v1 只允许无网络、无子进程、无 Secret 的脚本入口", 422)
        runtime_policy = "sandboxed_script_allowed"
        script_execution = {
            **script_execution,
            "approved_entrypoints": [declared_by_id[item] for item in approved_ids],
            "environment_digest": environment_digest,
            "approval_revision": SCRIPT_APPROVAL_REVISION,
        }
    return {
        "schema_version": "1.0",
        "skill_id": skill_id,
        "artifact_version_id": artifact_version_id,
        "version": version,
        "entrypoint": inspected["entrypoint"],
        "portable_format": "agent-skills-skill-md",
        "skill_md": {
            "name": metadata["name"],
            "description": metadata["description"].strip(),
            "license": metadata.get("license") or license_name,
            "compatibility": metadata.get("compatibility"),
            "metadata": metadata.get("metadata", {}),
        },
        "declared_tool_hints_raw": inspected["declared_tool_hints_raw"],
        "declared_tool_hints": inspected["declared_tool_hints"],
        "classification": {
            "skill_type": inspected["skill_type"],
            "contains_scripts": inspected["skill_type"] == "scripted",
            "dependencies": dependencies,
            "contains_binaries": any(item["media_type"] == "application/octet-stream" for item in inspected["files"]),
            "runtime_policy": runtime_policy,
        },
        "requested_capabilities": inspected["requested_capabilities"],
        "script_execution": script_execution,
        "file_summary": {
            "file_count": len(inspected["files"]),
            "total_uncompressed_bytes": sum(item["size_bytes"] for item in inspected["files"]),
            "script_count": inspected["scan_summary"]["script_count"],
            "reference_count": inspected["scan_summary"]["reference_count"],
            "asset_count": inspected["scan_summary"]["asset_count"],
        },
    }


def persist_immutable_artifact(content: bytes, storage_root: Path) -> Path:
    digest = hashlib.sha256(content).hexdigest()
    storage_root.mkdir(parents=True, exist_ok=True)
    destination = storage_root / digest[:2] / f"{digest}.zip"
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists():
        if hashlib.sha256(destination.read_bytes()).hexdigest() != digest:
            raise RuntimeError("内容寻址制品摘要冲突")
        return destination
    descriptor, temporary_name = tempfile.mkstemp(prefix=f".{digest}.", suffix=".tmp", dir=destination.parent)
    try:
        with os.fdopen(descriptor, "wb") as temporary:
            temporary.write(content)
            temporary.flush()
            os.fsync(temporary.fileno())
        os.replace(temporary_name, destination)
    finally:
        if os.path.exists(temporary_name):
            os.unlink(temporary_name)
    return destination
