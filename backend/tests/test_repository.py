import subprocess
import tempfile
import unittest
from pathlib import Path

from backend.repository import (
    RepositorySyncError,
    build_archive_from_git_repository,
    normalize_github_repository_url,
    normalize_source_subpath,
)


SKILL_MD = """---
name: repository-fixture
description: Verify deterministic repository materialization.
license: MIT
---

# Repository fixture
"""


def run_git(repository: Path, *arguments: str) -> None:
    subprocess.run(["git", *arguments], cwd=repository, check=True, capture_output=True)


class RepositoryMaterializationTests(unittest.TestCase):
    def create_repository(self) -> tuple[tempfile.TemporaryDirectory, Path]:
        temporary = tempfile.TemporaryDirectory()
        repository = Path(temporary.name)
        run_git(repository, "init", "-q")
        run_git(repository, "config", "user.email", "tests@skillsquare.local")
        run_git(repository, "config", "user.name", "Skill Square Tests")
        return temporary, repository

    def commit_all(self, repository: Path) -> None:
        run_git(repository, "add", "-A")
        run_git(repository, "commit", "-q", "-m", "fixture")

    def test_github_url_is_strictly_normalized(self) -> None:
        self.assertEqual(
            normalize_github_repository_url("https://github.com/openai/skills.git"),
            "https://github.com/openai/skills.git",
        )
        self.assertEqual(
            normalize_github_repository_url("https://github.com/openai/skills/"),
            "https://github.com/openai/skills.git",
        )
        for invalid in (
            "http://github.com/openai/skills",
            "https://localhost/repo/test",
            "https://github.com/openai/skills?ref=main",
            "https://token@github.com/openai/skills",
        ):
            with self.subTest(invalid=invalid), self.assertRaises(RepositorySyncError):
                normalize_github_repository_url(invalid)

    def test_source_subpath_rejects_traversal(self) -> None:
        self.assertEqual(normalize_source_subpath("/skills/example/"), "skills/example")
        with self.assertRaises(RepositorySyncError):
            normalize_source_subpath("skills/../secret")

    def test_subdirectory_materializes_as_deterministic_rooted_zip(self) -> None:
        temporary, repository = self.create_repository()
        self.addCleanup(temporary.cleanup)
        skill_root = repository / "skills" / "repository-fixture"
        (skill_root / "references").mkdir(parents=True)
        (skill_root / "SKILL.md").write_text(SKILL_MD, encoding="utf-8")
        (skill_root / "references" / "guide.md").write_text("# Guide\n", encoding="utf-8")
        (repository / "README.md").write_text("outside package\n", encoding="utf-8")
        self.commit_all(repository)

        first, inspected, root = build_archive_from_git_repository(repository, "skills/repository-fixture")
        second, _, _ = build_archive_from_git_repository(repository, "skills/repository-fixture")

        self.assertEqual(first, second)
        self.assertEqual(root, "skills/repository-fixture")
        self.assertEqual(inspected["entrypoint"], "SKILL.md")
        self.assertEqual([item["path"] for item in inspected["files"]], ["references/guide.md", "SKILL.md"])
        self.assertNotIn("README.md", [item["path"] for item in inspected["files"]])

    def test_multiple_skills_require_explicit_subpath(self) -> None:
        temporary, repository = self.create_repository()
        self.addCleanup(temporary.cleanup)
        for name in ("one", "two"):
            root = repository / "skills" / name
            root.mkdir(parents=True)
            root.joinpath("SKILL.md").write_text(SKILL_MD.replace("repository-fixture", name), encoding="utf-8")
        self.commit_all(repository)
        with self.assertRaisesRegex(RepositorySyncError, "多个 Skill"):
            build_archive_from_git_repository(repository)

    def test_subdirectory_archive_preserves_repository_license(self) -> None:
        temporary, repository = self.create_repository()
        self.addCleanup(temporary.cleanup)
        skill_root = repository / "skills" / "repository-fixture"
        skill_root.mkdir(parents=True)
        skill_root.joinpath("SKILL.md").write_text(SKILL_MD, encoding="utf-8")
        repository.joinpath("LICENSE").write_text("MIT License\n", encoding="utf-8")
        self.commit_all(repository)

        _, inspected, _ = build_archive_from_git_repository(repository, "skills/repository-fixture")

        self.assertEqual([item["path"] for item in inspected["files"]], ["LICENSE", "SKILL.md"])

    def test_symlink_is_rejected_before_blob_read(self) -> None:
        temporary, repository = self.create_repository()
        self.addCleanup(temporary.cleanup)
        repository.joinpath("SKILL.md").write_text(SKILL_MD, encoding="utf-8")
        repository.joinpath("target.txt").write_text("target\n", encoding="utf-8")
        repository.joinpath("link.txt").symlink_to("target.txt")
        self.commit_all(repository)
        with self.assertRaisesRegex(RepositorySyncError, "普通文件"):
            build_archive_from_git_repository(repository)


if __name__ == "__main__":
    unittest.main()
