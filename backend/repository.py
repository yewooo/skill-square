import os
import re
import subprocess
import tempfile
from dataclasses import dataclass
from io import BytesIO
from pathlib import Path, PurePosixPath
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from backend.archive import (
    MAX_FILES,
    MAX_SINGLE_FILE_BYTES,
    MAX_UNCOMPRESSED_BYTES,
    inspect_zip,
)


GITHUB_REPOSITORY_RE = re.compile(
    r"^https://github\.com/(?P<owner>[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,38}))/(?P<repo>[A-Za-z0-9_.-]+?)(?:\.git)?/?$"
)
GIT_TIMEOUT_SECONDS = 60
MAX_GIT_COMMAND_OUTPUT_BYTES = 30 * 1024 * 1024
MAX_GIT_TREE_OUTPUT_BYTES = 8 * 1024 * 1024
MAX_CLONE_METADATA_BYTES = 100 * 1024 * 1024
ROOT_LEGAL_FILE_RE = re.compile(r"^(?:licen[cs]e|copying|notice)(?:[._-].*)?$", re.IGNORECASE)


class RepositorySyncError(RuntimeError):
    pass


@dataclass(frozen=True)
class GitTreeEntry:
    mode: str
    object_type: str
    oid: str
    size: int
    path: str


def normalize_github_repository_url(value: str) -> str:
    match = GITHUB_REPOSITORY_RE.fullmatch(value.strip())
    if not match:
        raise RepositorySyncError("第一版仓库同步只接受 https://github.com/{owner}/{repo} 公开仓库地址")
    owner = match.group("owner")
    repository = match.group("repo")
    if repository in {".", ".."} or repository.startswith("."):
        raise RepositorySyncError("GitHub 仓库名称无效")
    return f"https://github.com/{owner}/{repository}.git"


def normalize_source_subpath(value: str | None) -> str | None:
    if value is None or not value.strip():
        return None
    cleaned = value.strip().replace("\\", "/").strip("/")
    parts = PurePosixPath(cleaned).parts
    if not parts or any(part in {"", ".", ".."} for part in parts):
        raise RepositorySyncError("Skill 子目录不安全")
    return "/".join(parts)


def _git_environment() -> dict[str, str]:
    environment = os.environ.copy()
    environment.update(
        {
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_ASKPASS": "true",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_SYSTEM": "/dev/null",
            "GIT_LFS_SKIP_SMUDGE": "1",
        }
    )
    return environment


def _run_git(
    arguments: list[str], *, cwd: Path | None = None, timeout: int = GIT_TIMEOUT_SECONDS,
    max_output_bytes: int = MAX_GIT_COMMAND_OUTPUT_BYTES,
) -> bytes:
    with tempfile.TemporaryFile() as stdout_file, tempfile.TemporaryFile() as stderr_file:
        try:
            result = subprocess.run(
                ["git", "-c", "core.hooksPath=/dev/null", "-c", "protocol.file.allow=never", *arguments],
                cwd=cwd,
                env=_git_environment(),
                stdin=subprocess.DEVNULL,
                stdout=stdout_file,
                stderr=stderr_file,
                check=False,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired as exc:
            raise RepositorySyncError("仓库同步超时，请检查仓库体积或稍后重试") from exc
        stdout_file.seek(0, os.SEEK_END)
        stdout_size = stdout_file.tell()
        if stdout_size > max_output_bytes:
            raise RepositorySyncError("Git 命令输出超过安全上限")
        stdout_file.seek(0)
        output = stdout_file.read()
        stderr_file.seek(0)
        stderr = stderr_file.read(min(MAX_GIT_COMMAND_OUTPUT_BYTES, 1 * 1024 * 1024))
    if result.returncode != 0:
        error = stderr.decode("utf-8", errors="replace").strip().splitlines()
        summary = error[-1][:300] if error else "git 命令失败"
        raise RepositorySyncError(f"仓库同步失败：{summary}")
    return output


def _directory_size(path: Path) -> int:
    total = 0
    for root, _, files in os.walk(path):
        for filename in files:
            try:
                total += (Path(root) / filename).stat().st_size
            except FileNotFoundError:
                continue
            if total > MAX_CLONE_METADATA_BYTES:
                return total
    return total


def _list_tree(repository_path: Path) -> list[GitTreeEntry]:
    raw = _run_git(
        ["ls-tree", "-r", "-z", "--full-tree", "HEAD"], cwd=repository_path,
        max_output_bytes=MAX_GIT_TREE_OUTPUT_BYTES,
    )
    entries: list[GitTreeEntry] = []
    for record in raw.split(b"\0"):
        if not record:
            continue
        try:
            header, raw_path = record.split(b"\t", 1)
            mode, object_type, oid = header.decode("ascii").split()
            path = raw_path.decode("utf-8", errors="strict")
        except (ValueError, UnicodeDecodeError) as exc:
            raise RepositorySyncError("Git tree 包含无法解析的文件记录") from exc
        entries.append(GitTreeEntry(mode=mode, object_type=object_type, oid=oid, size=-1, path=path))
    return entries


def _select_skill_root(entries: list[GitTreeEntry], requested_subpath: str | None) -> str:
    if requested_subpath:
        prefix = f"{requested_subpath}/"
        selected_paths = [entry.path for entry in entries if entry.path.startswith(prefix)]
        if not selected_paths:
            raise RepositorySyncError("指定的 Skill 子目录在当前 commit 中不存在")
        skill_files = [path for path in selected_paths if PurePosixPath(path).name.casefold() == "skill.md"]
        if len(skill_files) != 1 or skill_files[0] != f"{requested_subpath}/SKILL.md":
            raise RepositorySyncError("指定子目录必须以 SKILL.md 为根入口，且只能包含一个 Skill")
        return requested_subpath

    candidates = [entry.path for entry in entries if PurePosixPath(entry.path).name.casefold() == "skill.md"]
    if not candidates:
        raise RepositorySyncError("仓库中没有找到 SKILL.md")
    if len(candidates) > 1:
        raise RepositorySyncError("仓库包含多个 Skill，请在提交时指定 Skill 子目录")
    parent = PurePosixPath(candidates[0]).parent.as_posix()
    return "" if parent == "." else parent


def build_archive_from_git_repository(repository_path: Path, source_subpath: str | None = None) -> tuple[bytes, dict, str]:
    entries = _list_tree(repository_path)
    root = _select_skill_root(entries, normalize_source_subpath(source_subpath))
    prefix = f"{root}/" if root else ""
    selected: list[tuple[GitTreeEntry, str]] = []
    for entry in entries:
        if prefix and not entry.path.startswith(prefix):
            continue
        relative_path = entry.path[len(prefix):] if prefix else entry.path
        if not relative_path:
            continue
        if entry.object_type != "blob" or entry.mode not in {"100644", "100755"}:
            raise RepositorySyncError(f"Skill 包只允许普通文件，已拒绝：{entry.path}")
        selected.append((entry, relative_path))

    # A monorepo commonly keeps its license at the repository root while each
    # Skill lives in a subdirectory. Preserve those legal notices in the
    # distributed archive instead of silently stripping the attribution that
    # allows us to redistribute the selected Skill.
    if root:
        selected_names = {relative_path.casefold() for _, relative_path in selected}
        for entry in entries:
            if "/" in entry.path or not ROOT_LEGAL_FILE_RE.fullmatch(entry.path):
                continue
            if entry.path.casefold() in selected_names:
                continue
            if entry.object_type != "blob" or entry.mode not in {"100644", "100755"}:
                raise RepositorySyncError(f"仓库根目录许可证不是普通文件，已拒绝：{entry.path}")
            selected.append((entry, entry.path))
            selected_names.add(entry.path.casefold())

    if not selected or len(selected) > MAX_FILES:
        raise RepositorySyncError(f"Skill 文件数量必须在 1 到 {MAX_FILES} 之间")
    sized: list[tuple[GitTreeEntry, str]] = []
    for entry, relative_path in selected:
        raw_size = _run_git(["cat-file", "-s", entry.oid], cwd=repository_path, timeout=15)
        try:
            size = int(raw_size.decode("ascii").strip())
        except ValueError as exc:
            raise RepositorySyncError(f"无法读取 Git blob 大小：{entry.path}") from exc
        sized.append((GitTreeEntry(entry.mode, entry.object_type, entry.oid, size, entry.path), relative_path))
    selected = sized
    if any(entry.size > MAX_SINGLE_FILE_BYTES for entry, _ in selected):
        raise RepositorySyncError("Skill 包含超过 10 MiB 的单个文件")
    if sum(entry.size for entry, _ in selected) > MAX_UNCOMPRESSED_BYTES:
        raise RepositorySyncError("Skill 解压后总大小超过 25 MiB")

    buffer = BytesIO()
    with ZipFile(buffer, "w", compression=ZIP_DEFLATED, compresslevel=9) as archive:
        for entry, relative_path in sorted(selected, key=lambda item: item[1].casefold()):
            body = _run_git(
                ["cat-file", "blob", entry.oid], cwd=repository_path, timeout=15,
                max_output_bytes=MAX_SINGLE_FILE_BYTES,
            )
            if len(body) != entry.size:
                raise RepositorySyncError(f"Git blob 大小与 tree 记录不一致：{entry.path}")
            info = ZipInfo(relative_path, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            archive.writestr(info, body)
    content = buffer.getvalue()
    inspected = inspect_zip(content)
    return content, inspected, root


def materialize_github_repository(repository_url: str, source_subpath: str | None = None) -> dict:
    normalized_url = normalize_github_repository_url(repository_url)
    normalized_subpath = normalize_source_subpath(source_subpath)
    with tempfile.TemporaryDirectory(prefix="skill-square-repository-") as temporary_directory:
        repository_path = Path(temporary_directory) / "repository"
        _run_git(
            [
                "clone", "--depth=1", "--filter=blob:none", "--no-checkout", "--single-branch",
                "--config", "submodule.recurse=false", normalized_url, str(repository_path),
            ],
            timeout=GIT_TIMEOUT_SECONDS,
        )
        if _directory_size(repository_path) > MAX_CLONE_METADATA_BYTES:
            raise RepositorySyncError("浅克隆数据超过 100 MiB 安全上限")
        commit_sha = _run_git(["rev-parse", "HEAD"], cwd=repository_path).decode("ascii").strip()
        source_ref = _run_git(["symbolic-ref", "--short", "HEAD"], cwd=repository_path).decode("utf-8").strip()
        content, inspected, resolved_subpath = build_archive_from_git_repository(repository_path, normalized_subpath)
    return {
        "content": content,
        "inspected": inspected,
        "repository_url": normalized_url.removesuffix(".git"),
        "source_subpath": resolved_subpath or None,
        "source_commit_sha": commit_sha,
        "source_ref": source_ref,
    }
