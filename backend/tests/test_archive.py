import hashlib
import unittest
from io import BytesIO
from zipfile import ZIP_DEFLATED, ZipFile

from fastapi import HTTPException

from backend.archive import (
    build_execution_profile,
    build_normalized_manifest,
    canonical_json_bytes,
    inspect_zip,
)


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
        self.assertEqual(manifest["classification"]["install_policy"], "install_allowed")
        self.assertEqual(manifest["classification"]["execution_policy"], "review_required")

    def test_script_admin_approval_freezes_entrypoint_and_environment(self) -> None:
        inspected = inspect_zip(
            make_zip({"SKILL.md": SCRIPT_SKILL_MD, "scripts/main.py": b"print('ok')\n"})
        )
        artifact_digest = inspected["artifact_sha256"]
        approval = {
            "approved_entrypoint_ids": ["generate-report"],
            "runtime_image_id": "agent-studio-report-runtime",
            "runtime_image_digest": f"sha256:{'a' * 64}",
            "adapter_id": "report-builder-v1",
            "adapter_digest": f"sha256:{'b' * 64}",
            "environment_digest": f"sha256:{'c' * 64}",
            "input_schema": {"type": "object"},
            "output_schema": {"type": "object"},
            "capabilities": {
                "network_mode": "none",
                "subprocess_policy": "none",
                "max_cases": 10,
                "max_model_calls": 0,
                "max_tool_calls_per_case": 0,
                "max_wall_time_seconds": 120,
            },
        }
        profile, profile_digest = build_execution_profile(
            inspected,
            profile_id="sep_12345678",
            artifact_version_id="sav_12345678",
            artifact_digest=artifact_digest,
            reviewed_by="usr_admin",
            reviewed_at="2026-07-28T12:00:00+00:00",
            approval=approval,
        )
        manifest = build_normalized_manifest(
            inspected,
            skill_id="sk_script",
            artifact_version_id="sav_12345678",
            version="1.0.0",
            license_name="MIT",
            execution_profile=profile,
            execution_profile_digest=profile_digest,
        )
        self.assertEqual(
            manifest["classification"]["runtime_policy"],
            "sandboxed_script_allowed",
        )
        self.assertEqual(manifest["classification"]["install_policy"], "install_allowed")
        self.assertEqual(manifest["classification"]["execution_policy"], "sandboxed_allowed")
        execution = manifest["script_execution"]
        self.assertEqual(execution["environment_digest"], approval["environment_digest"])
        self.assertEqual(execution["approval_revision"], "script_review_v2")
        self.assertEqual(execution["approved_entrypoints"][0]["id"], "generate-report")
        self.assertEqual(execution["execution_profile_digest"], f"sha256:{profile_digest}")

    def test_script_approval_requires_controlled_subprocess_policy(self) -> None:
        inspected = inspect_zip(
            make_zip(
                {
                    "SKILL.md": SCRIPT_SKILL_MD,
                    "scripts/main.py": b"import subprocess\nsubprocess.run(['true'])\n",
                }
            )
        )
        with self.assertRaises(HTTPException) as context:
            build_execution_profile(
                inspected,
                profile_id="sep_12345678",
                artifact_version_id="sav_12345678",
                artifact_digest=inspected["artifact_sha256"],
                reviewed_by="usr_admin",
                reviewed_at="2026-07-28T12:00:00+00:00",
                approval={
                    "approved_entrypoint_ids": ["generate-report"],
                    "runtime_image_id": "agent-studio-report-runtime",
                    "runtime_image_digest": f"sha256:{'a' * 64}",
                    "adapter_id": "report-builder-v1",
                    "adapter_digest": f"sha256:{'b' * 64}",
                    "environment_digest": f"sha256:{'c' * 64}",
                    "capabilities": {"subprocess_policy": "none"},
                },
            )
        self.assertIn("受控子进程", context.exception.detail)

    def test_mcp_builder_files_are_classified_by_role(self) -> None:
        mcp_skill = b"""---
name: mcp-builder
description: Evaluate a registered MCP provider in a governed sandbox.
license: MIT
---

# MCP builder
"""
        inspected = inspect_zip(make_zip({
            "SKILL.md": mcp_skill,
            "scripts/evaluation.py": b"def main():\n    return 0\n\nif __name__ == '__main__':\n    main()\n",
            "scripts/connections.py": b"def connect():\n    return None\n",
            "scripts/requirements.txt": b"anthropic==0.60.0\nmcp==1.12.0\n",
            "scripts/example_evaluation.xml": b"<evaluation />\n",
            "references/method.md": b"# Evaluation method\n",
        }))
        roles = {item["path"]: item["file_role"] for item in inspected["files"]}
        self.assertEqual(roles["scripts/evaluation.py"], "entrypoint_candidate")
        self.assertEqual(roles["scripts/connections.py"], "helper_module")
        self.assertEqual(roles["scripts/requirements.txt"], "dependency_manifest")
        self.assertEqual(roles["scripts/example_evaluation.xml"], "test_data")
        self.assertEqual(roles["references/method.md"], "reference")
        self.assertEqual(inspected["install_policy"], "install_allowed")
        self.assertEqual(inspected["content_mode"], "resources_with_scripts")
        self.assertEqual(inspected["execution_policy"], "review_required")
        self.assertEqual(
            [item["path"] for item in inspected["scan_summary"]["script_entrypoints"]],
            ["scripts/evaluation.py"],
        )


if __name__ == "__main__":
    unittest.main()
