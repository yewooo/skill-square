import hashlib
import unittest
from io import BytesIO
from zipfile import ZIP_DEFLATED, ZipFile

from fastapi import HTTPException

from backend.archive import build_normalized_manifest, canonical_json_bytes, inspect_zip


SKILL_MD = b"""---
name: reliable-research
description: Research public sources with traceable citations.
license: MIT
allowed-tools:
  - Read
  - WebSearch
---

# Reliable research
"""

SCRIPT_SKILL_MD = b"""---
name: report-builder
description: Build a deterministic report in an isolated runtime.
license: MIT
metadata:
  skill_square:
    execution:
      entrypoints:
        - id: generate-report
          path: scripts/main.py
          runtime: python-3.11
          description: Generate a Markdown report from structured JSON input.
---

# Report builder
"""


def make_zip(files: dict[str, bytes], compression: int = ZIP_DEFLATED) -> bytes:
    output = BytesIO()
    with ZipFile(output, "w", compression=compression) as archive:
        for path, body in files.items():
            archive.writestr(path, body)
    return output.getvalue()


class ArchiveInspectionTests(unittest.TestCase):
    def assert_archive_error(self, files: dict[str, bytes], expected: str) -> None:
        with self.assertRaises(HTTPException) as context:
            inspect_zip(make_zip(files))
        self.assertIn(expected, context.exception.detail)

    def test_valid_resource_skill_builds_normalized_metadata(self) -> None:
        content = make_zip({"SKILL.md": SKILL_MD, "references/method.md": b"# Method\n"})
        result = inspect_zip(content)
        self.assertEqual(result["metadata"]["name"], "reliable-research")
        self.assertEqual(result["skill_type"], "resource_enhanced")
        self.assertEqual(result["runtime_policy"], "resources_read_only_allowed")
        self.assertEqual(result["declared_tool_hints"], ["read", "websearch"])
        self.assertEqual(result["files"][0]["media_type"], "text/markdown")
        self.assertEqual(result["artifact_sha256"], hashlib.sha256(content).hexdigest())

    def test_single_wrapper_directory_is_allowed(self) -> None:
        result = inspect_zip(make_zip({"reliable-research/SKILL.md": SKILL_MD, "reliable-research/assets/template.txt": b"ok"}))
        self.assertEqual(result["package_root"], "reliable-research")

    def test_path_traversal_is_rejected(self) -> None:
        self.assert_archive_error({"SKILL.md": SKILL_MD, "../secret.txt": b"secret"}, "不安全")

    def test_casefold_duplicate_is_rejected(self) -> None:
        self.assert_archive_error({"SKILL.md": SKILL_MD, "assets/A.txt": b"a", "assets/a.TXT": b"b"}, "重复路径")

    def test_more_than_one_skill_md_is_rejected(self) -> None:
        self.assert_archive_error({"one/SKILL.md": SKILL_MD, "two/SKILL.md": SKILL_MD}, "且只能")

    def test_invalid_frontmatter_name_is_rejected(self) -> None:
        invalid = SKILL_MD.replace(b"reliable-research", b"Reliable Research")
        self.assert_archive_error({"SKILL.md": invalid}, "name")

    def test_file_directory_conflict_is_rejected(self) -> None:
        self.assert_archive_error({"SKILL.md": SKILL_MD, "assets/logo.txt": b"a", "assets": b"b"}, "冲突")

    def test_manifest_digest_is_deterministic(self) -> None:
        inspected = inspect_zip(make_zip({"SKILL.md": SKILL_MD}))
        manifest = build_normalized_manifest(
            inspected,
            skill_id="sk_example",
            artifact_version_id="sav_example",
            version="1.0.0",
            license_name="MIT",
        )
        first = canonical_json_bytes(manifest)
        second = canonical_json_bytes(dict(reversed(list(manifest.items()))))
        self.assertEqual(first, second)
        self.assertEqual(hashlib.sha256(first).hexdigest(), hashlib.sha256(second).hexdigest())

    def test_script_entrypoint_is_declared_but_blocked_without_admin_approval(self) -> None:
        inspected = inspect_zip(
            make_zip({"SKILL.md": SCRIPT_SKILL_MD, "scripts/main.py": b"print('ok')\n"})
        )
        self.assertEqual(inspected["runtime_policy"], "script_execution_blocked")
        entrypoint = inspected["script_execution"]["entrypoints"][0]
        self.assertEqual(entrypoint["id"], "generate-report")
        self.assertEqual(entrypoint["path"], "scripts/main.py")
        self.assertEqual(entrypoint["runtime"], "python-3.11")
        self.assertEqual(len(entrypoint["file_sha256"]), 64)
        self.assertEqual(
            inspected["scan_summary"]["script_entrypoints"][0]["id"],
            "generate-report",
        )

        manifest = build_normalized_manifest(
            inspected,
            skill_id="sk_script",
            artifact_version_id="sav_script",
            version="1.0.0",
            license_name="MIT",
        )
        self.assertEqual(
            manifest["classification"]["runtime_policy"],
            "script_execution_blocked",
        )

    def test_script_admin_approval_freezes_entrypoint_and_environment(self) -> None:
        inspected = inspect_zip(
            make_zip({"SKILL.md": SCRIPT_SKILL_MD, "scripts/main.py": b"print('ok')\n"})
        )
        environment_digest = f"sha256:{'a' * 64}"
        manifest = build_normalized_manifest(
            inspected,
            skill_id="sk_script",
            artifact_version_id="sav_script",
            version="1.0.0",
            license_name="MIT",
            script_runtime_approval={
                "approved_entrypoint_ids": ["generate-report"],
                "environment_digest": environment_digest,
            },
        )
        self.assertEqual(
            manifest["classification"]["runtime_policy"],
            "sandboxed_script_allowed",
        )
        execution = manifest["script_execution"]
        self.assertEqual(execution["environment_digest"], environment_digest)
        self.assertEqual(execution["approval_revision"], "script_review_v1")
        self.assertEqual(execution["approved_entrypoints"][0]["id"], "generate-report")

    def test_script_approval_rejects_detected_network_or_subprocess(self) -> None:
        inspected = inspect_zip(
            make_zip(
                {
                    "SKILL.md": SCRIPT_SKILL_MD,
                    "scripts/main.py": b"import subprocess\nsubprocess.run(['true'])\n",
                }
            )
        )
        with self.assertRaises(HTTPException) as context:
            build_normalized_manifest(
                inspected,
                skill_id="sk_script",
                artifact_version_id="sav_script",
                version="1.0.0",
                license_name="MIT",
                script_runtime_approval={
                    "approved_entrypoint_ids": ["generate-report"],
                    "environment_digest": f"sha256:{'b' * 64}",
                },
            )
        self.assertIn("无子进程", context.exception.detail)


if __name__ == "__main__":
    unittest.main()
