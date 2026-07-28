import ast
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
TEST_DATA_SUFFIXES = {".xml", ".csv", ".jsonl"}
ENTRYPOINT_NAME_HINTS = {
    "main",
    "cli",
    "run",
    "execute",
    "evaluation",
    "evaluate",
    "generate",
    "build",
}
FILE_ROLES = {
    "instruction",
    "reference",
    "asset",
    "dependency_manifest",
    "test_data",
    "helper_module",
    "entrypoint_candidate",
    "blocked_binary",
}
SKILL_NAME_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
SCRIPT_ENTRYPOINT_ID_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
SCRIPT_RUNTIME_SUFFIXES = {
    "python-3.11": {".py"},
    "python-3.12": {".py"},
    "node-22": {".js", ".mjs", ".cjs"},
}
SCRIPT_APPROVAL_REVISION = "script_review_v2"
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
    if name in DEPENDENCY_FILES:
        return "dependency"
    if PurePosixPath(path).suffix.lower() in SCRIPT_SUFFIXES:
        return "script"
    if "/references/" in f"/{lowered}" or "/reference/" in f"/{lowered}":
        return "reference"
    if "/assets/" in f"/{lowered}":
        return "asset"
    return "other"


def _python_entrypoint_candidate(body: bytes) -> bool:
    try:
        tree = ast.parse(body.decode("utf-8", errors="strict"))
    except (SyntaxError, UnicodeDecodeError):
        return False
    has_main_function = any(
        isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.name in {"main", "run", "evaluate"}
        for node in tree.body
    )
    has_main_guard = any(
        isinstance(node, ast.If)
        and isinstance(node.test, ast.Compare)
        and isinstance(node.test.left, ast.Name)
        and node.test.left.id == "__name__"
        for node in tree.body
    )
    return has_main_function and has_main_guard


def _file_role(path: str, body: bytes, file_kind: str) -> str:
    pure = PurePosixPath(path)
    lowered = path.casefold()
    name = pure.name.casefold()
    suffix = pure.suffix.casefold()
    inside_scripts = "/scripts/" in f"/{lowered}"
    if name == "skill.md":
        return "instruction"
    if name in DEPENDENCY_FILES:
        return "dependency_manifest"
    if inside_scripts and (
        suffix in TEST_DATA_SUFFIXES
        or name.startswith(("example_", "test_", "fixture_"))
    ):
        return "test_data"
    if file_kind == "script":
        stem = pure.stem.casefold().replace("_", "-")
        if (
            suffix == ".py"
            and (_python_entrypoint_candidate(body) or stem in ENTRYPOINT_NAME_HINTS)
        ):
            return "entrypoint_candidate"
        if stem in ENTRYPOINT_NAME_HINTS:
            return "entrypoint_candidate"
        return "helper_module"
    if file_kind == "reference":
        return "reference"
    if file_kind == "asset":
        return "asset"
    if _media_type(path) == "application/octet-stream":
        return "blocked_binary"
    return "reference"


def _candidate_id(path: str, used_ids: set[str]) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", PurePosixPath(path).stem.casefold()).strip("-")
    base = base or "entrypoint"
    candidate = base
    index = 2
    while candidate in used_ids:
        candidate = f"{base}-{index}"
        index += 1
    used_ids.add(candidate)
    return candidate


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
            role = _file_role(path, body, kind)
            files.append(
                {
                    "path": path,
                    "normalized_path": path.casefold(),
                    "size_bytes": info.file_size,
                    "sha256": hashlib.sha256(body).hexdigest(),
                    "media_type": _media_type(path),
                    "file_kind": kind,
                    "file_role": role,
                    "is_executable": role == "entrypoint_candidate",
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
    declared_by_path = {
        str(item["path"]): item
        for item in script_execution.get("entrypoints", [])
        if isinstance(item, dict)
    }
    for item in files:
        if item["path"] in declared_by_path:
            item["file_role"] = "entrypoint_candidate"
            item["is_executable"] = True
    used_candidate_ids = {
        str(item.get("id") or "")
        for item in script_execution.get("entrypoints", [])
        if isinstance(item, dict)
    }
    execution_candidates = list(script_execution.get("entrypoints", []))
    declared_paths = {str(item.get("path") or "") for item in execution_candidates}
    for item in files:
        if item["file_role"] != "entrypoint_candidate" or item["path"] in declared_paths:
            continue
        suffix = PurePosixPath(item["path"]).suffix.casefold()
        runtime = next(
            (
                runtime_name
                for runtime_name, suffixes in SCRIPT_RUNTIME_SUFFIXES.items()
                if suffix in suffixes
            ),
            "",
        )
        if not runtime:
            item["file_role"] = "helper_module"
            item["is_executable"] = False
            continue
        execution_candidates.append(
            {
                "id": _candidate_id(item["path"], used_candidate_ids),
                "path": item["path"],
                "runtime": runtime,
                "description": f"扫描发现的候选入口：{PurePosixPath(item['path']).name}",
                "file_sha256": item["sha256"],
                "discovery_source": "static_analysis",
            }
        )
    script_execution = {
        **script_execution,
        "entrypoints": execution_candidates,
    }
    combined_scripts = "\n".join(script_bodies).lower()
    network_access = any(token in combined_scripts for token in ("requests.", "httpx.", "urllib", "fetch(", "axios"))
    shell_access = any(token in combined_scripts for token in ("subprocess", "os.system", "shell=true", "child_process"))
    env_access = any(token in combined_scripts for token in ("os.environ", "getenv(", "process.env"))
    dangerous_commands = sum(
        len(pattern.findall(combined_scripts))
        for pattern in DANGEROUS_COMMAND_PATTERNS
    )
    counts = {
        "script": sum(
            1
            for item in files
            if item["file_role"] in {"entrypoint_candidate", "helper_module"}
        ),
        "reference": sum(1 for item in files if item["file_role"] == "reference"),
        "asset": sum(1 for item in files if item["file_role"] == "asset"),
    }
    if counts["script"]:
        skill_type = "scripted"
        runtime_policy = "script_execution_blocked"
        install_policy = "install_allowed"
        content_mode = "resources_with_scripts"
        execution_policy = "review_required"
    elif counts["reference"] or counts["asset"]:
        skill_type = "resource_enhanced"
        runtime_policy = "resources_read_only_allowed"
        install_policy = "install_allowed"
        content_mode = "resources_read_only"
        execution_policy = "not_applicable"
    else:
        skill_type = "instruction_only"
        runtime_policy = "instruction_only_allowed"
        install_policy = "install_allowed"
        content_mode = "instruction_only"
        execution_policy = "not_applicable"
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
        "install_policy": install_policy,
        "content_mode": content_mode,
        "execution_policy": execution_policy,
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
            "script_entrypoints": execution_candidates,
            "file_roles": {
                role: sum(1 for item in files if item["file_role"] == role)
                for role in sorted(FILE_ROLES)
            },
            "script_network_requested": bool(script_execution.get("network_requested")),
            "script_secret_names": list(script_execution.get("secret_names") or []),
        },
        "artifact_sha256": hashlib.sha256(content).hexdigest(),
    }


def build_execution_profile(
    inspected: dict[str, Any],
    *,
    profile_id: str,
    artifact_version_id: str,
    artifact_digest: str,
    reviewed_by: str,
    reviewed_at: str,
    approval: dict[str, Any],
) -> tuple[dict[str, Any], str]:
    if inspected["skill_type"] != "scripted":
        raise _archive_error("只有包含脚本的 Skill 可以创建执行审批配置", 422)
    if not re.fullmatch(r"sep_[A-Za-z0-9_-]{8,80}", profile_id):
        raise _archive_error("执行审批配置 ID 格式无效", 422)
    if not re.fullmatch(r"sav_[A-Za-z0-9_-]{8,80}", artifact_version_id):
        raise _archive_error("Artifact 版本 ID 格式无效", 422)
    if not re.fullmatch(r"[0-9a-f]{64}", artifact_digest):
        raise _archive_error("Artifact 摘要格式无效", 422)
    approved_ids = list(approval.get("approved_entrypoint_ids") or [])
    candidates = {
        str(item.get("id") or ""): item
        for item in inspected.get("script_execution", {}).get("entrypoints", [])
        if isinstance(item, dict)
    }
    if not approved_ids or len(set(approved_ids)) != len(approved_ids):
        raise _archive_error("脚本批准必须选择至少一个且不重复的固定入口", 422)
    if any(item not in candidates for item in approved_ids):
        raise _archive_error("脚本批准包含未发现的入口", 422)

    runtime_image_id = str(approval.get("runtime_image_id") or "")
    adapter_id = str(approval.get("adapter_id") or "")
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{2,127}", runtime_image_id):
        raise _archive_error("运行镜像 ID 格式无效", 422)
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{2,127}", adapter_id):
        raise _archive_error("平台 Adapter ID 格式无效", 422)
    digest_fields = {
        "runtime_image_digest": str(approval.get("runtime_image_digest") or ""),
        "adapter_digest": str(approval.get("adapter_digest") or ""),
        "environment_digest": str(approval.get("environment_digest") or ""),
    }
    if any(not re.fullmatch(r"sha256:[0-9a-f]{64}", value) for value in digest_fields.values()):
        raise _archive_error("运行镜像、Adapter 和环境必须绑定有效 SHA-256 摘要", 422)

    input_schema = approval.get("input_schema") or {}
    output_schema = approval.get("output_schema") or {}
    if not isinstance(input_schema, dict) or not isinstance(output_schema, dict):
        raise _archive_error("脚本输入输出 Schema 必须是 JSON 对象", 422)
    if len(canonical_json_bytes({"input": input_schema, "output": output_schema})) > 64 * 1024:
        raise _archive_error("脚本输入输出 Schema 总大小不能超过 64 KiB", 422)

    capabilities = approval.get("capabilities") or {}
    if not isinstance(capabilities, dict):
        raise _archive_error("脚本执行能力配置必须是对象", 422)
    allowed_capability_fields = {
        "network_mode",
        "mcp_provider_ids",
        "model_profile_ids",
        "subprocess_policy",
        "max_cases",
        "max_model_calls",
        "max_tool_calls_per_case",
        "max_wall_time_seconds",
    }
    unknown_capabilities = set(capabilities) - allowed_capability_fields
    if unknown_capabilities:
        raise _archive_error(
            f"脚本执行能力包含未知字段：{', '.join(sorted(unknown_capabilities))}",
            422,
        )
    network_mode = str(capabilities.get("network_mode") or "none")
    subprocess_policy = str(capabilities.get("subprocess_policy") or "none")
    provider_ids = list(capabilities.get("mcp_provider_ids") or [])
    model_profile_ids = list(capabilities.get("model_profile_ids") or [])
    capability_id_pattern = re.compile(r"[a-z0-9][a-z0-9._-]{2,127}")
    if (
        len(provider_ids) > 16
        or len(model_profile_ids) > 8
        or any(not isinstance(value, str) or not capability_id_pattern.fullmatch(value) for value in provider_ids + model_profile_ids)
    ):
        raise _archive_error("MCP Provider 或模型配置 ID 无效", 422)
    if network_mode not in {"none", "reviewed_providers"}:
        raise _archive_error("网络能力只能是 none 或 reviewed_providers", 422)
    if subprocess_policy not in {"none", "reviewed_entrypoint_only"}:
        raise _archive_error("子进程能力只能是 none 或 reviewed_entrypoint_only", 422)
    if network_mode == "reviewed_providers" and not provider_ids and not model_profile_ids:
        raise _archive_error("受控网络能力必须至少绑定一个 MCP Provider 或模型配置", 422)
    if inspected["requested_capabilities"].get("direct_network_egress") and network_mode == "none":
        raise _archive_error("该入口需要网络能力，请绑定受审核 Provider 或保持脚本待审核", 422)
    if inspected["requested_capabilities"].get("shell_execution") and subprocess_policy == "none":
        raise _archive_error("该入口需要受控子进程能力，请绑定 reviewed_entrypoint_only 或保持脚本待审核", 422)
    if inspected["requested_capabilities"].get("secret_names"):
        raise _archive_error("平台不批准把长期 Secret 直接交给 Skill", 422)

    numeric_capabilities = {
        "max_cases": int(capabilities.get("max_cases", 10)),
        "max_model_calls": int(capabilities.get("max_model_calls", 80)),
        "max_tool_calls_per_case": int(capabilities.get("max_tool_calls_per_case", 20)),
        "max_wall_time_seconds": int(capabilities.get("max_wall_time_seconds", 300)),
    }
    numeric_limits = {
        "max_cases": (1, 100),
        "max_model_calls": (0, 1000),
        "max_tool_calls_per_case": (0, 100),
        "max_wall_time_seconds": (1, 900),
    }
    if any(
        not minimum <= numeric_capabilities[name] <= maximum
        for name, (minimum, maximum) in numeric_limits.items()
    ):
        raise _archive_error("脚本执行预算超出平台允许范围", 422)
    normalized_capabilities = {
        "network_mode": network_mode,
        "mcp_provider_ids": provider_ids,
        "model_profile_ids": model_profile_ids,
        "subprocess_policy": subprocess_policy,
        **numeric_capabilities,
    }
    entrypoints = [
        {
            "id": candidates[item]["id"],
            "source_path": candidates[item]["path"],
            "source_sha256": candidates[item]["file_sha256"],
            "language_runtime": candidates[item]["runtime"],
            "adapter": {
                "id": adapter_id,
                "digest": digest_fields["adapter_digest"],
            },
            "input_schema": input_schema,
            "output_schema": output_schema,
        }
        for item in approved_ids
    ]
    profile = {
        "schema_version": "skill_execution_profile.v2",
        "profile_id": profile_id,
        "artifact_version_id": artifact_version_id,
        "artifact_digest": f"sha256:{artifact_digest}",
        "approval_revision": SCRIPT_APPROVAL_REVISION,
        "entrypoints": entrypoints,
        "runtime_image": {
            "id": runtime_image_id,
            "digest": digest_fields["runtime_image_digest"],
        },
        "environment_digest": digest_fields["environment_digest"],
        "capabilities": normalized_capabilities,
        "reviewed_at": reviewed_at,
        "reviewed_by": reviewed_by,
    }
    profile_digest = hashlib.sha256(canonical_json_bytes(profile)).hexdigest()
    return profile, profile_digest


def build_normalized_manifest(
    inspected: dict[str, Any], *, skill_id: str, artifact_version_id: str, version: str, license_name: str,
    execution_profile: dict[str, Any] | None = None,
    execution_profile_digest: str | None = None,
) -> dict[str, Any]:
    metadata = inspected["metadata"]
    dependencies = inspected["scan_summary"].get("dependencies", [])
    runtime_policy = inspected["runtime_policy"]
    install_policy = inspected["install_policy"]
    content_mode = inspected["content_mode"]
    execution_policy = inspected["execution_policy"]
    script_execution = dict(inspected.get("script_execution") or {})
    if inspected["skill_type"] == "scripted" and execution_profile:
        if not execution_profile_digest or not re.fullmatch(r"[0-9a-f]{64}", execution_profile_digest):
            raise _archive_error("执行审批配置缺少有效摘要", 422)
        if execution_profile.get("artifact_version_id") != artifact_version_id:
            raise _archive_error("执行审批配置与 Artifact 版本不一致", 422)
        runtime_policy = "sandboxed_script_allowed"
        execution_policy = "sandboxed_allowed"
        approved_entrypoints = [
            {
                "id": item["id"],
                "path": item["source_path"],
                "runtime": item["language_runtime"],
                "file_sha256": item["source_sha256"],
                "adapter_id": item["adapter"]["id"],
                "adapter_digest": item["adapter"]["digest"],
            }
            for item in execution_profile["entrypoints"]
        ]
        script_execution = {
            **script_execution,
            "approved_entrypoints": approved_entrypoints,
            "environment_digest": execution_profile["environment_digest"],
            "runtime_image": execution_profile["runtime_image"],
            "execution_profile_id": execution_profile["profile_id"],
            "execution_profile_digest": f"sha256:{execution_profile_digest}",
            "approval_revision": SCRIPT_APPROVAL_REVISION,
        }
    return {
        "schema_version": "1.1",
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
            "install_policy": install_policy,
            "content_mode": content_mode,
            "execution_policy": execution_policy,
        },
        "distribution_policy": {
            "install_policy": install_policy,
            "content_mode": content_mode,
            "execution_policy": execution_policy,
            "execution_profile_id": execution_profile["profile_id"] if execution_profile else None,
            "execution_profile_digest": (
                f"sha256:{execution_profile_digest}"
                if execution_profile_digest
                else None
            ),
        },
        "requested_capabilities": inspected["requested_capabilities"],
        "script_execution": script_execution,
        "file_summary": {
            "file_count": len(inspected["files"]),
            "total_uncompressed_bytes": sum(item["size_bytes"] for item in inspected["files"]),
            "script_count": inspected["scan_summary"]["script_count"],
            "reference_count": inspected["scan_summary"]["reference_count"],
            "asset_count": inspected["scan_summary"]["asset_count"],
            "file_roles": inspected["scan_summary"]["file_roles"],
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
