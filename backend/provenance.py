from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any


MAX_COSIGN_BUNDLE_BYTES = 1024 * 1024


@dataclass(frozen=True)
class ProvenanceVerification:
    status: str
    verifier: str
    verifier_version: str
    identity: str | None
    issuer: str | None
    summary: dict[str, Any]
    failure_code: str | None = None
    failure_message: str | None = None


def _certificate_file() -> str | None:
    for candidate in (
        "/opt/homebrew/etc/ca-certificates/cert.pem",
        "/etc/ssl/cert.pem",
    ):
        if Path(candidate).is_file():
            return candidate
    return None


def verify_cosign_bundle(
    artifact: bytes,
    bundle_bytes: bytes,
) -> tuple[dict[str, Any], ProvenanceVerification]:
    if not bundle_bytes or len(bundle_bytes) > MAX_COSIGN_BUNDLE_BYTES:
        raise ValueError("Cosign bundle 必须为不超过 1 MiB 的 JSON 文件")
    try:
        bundle = json.loads(bundle_bytes)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Cosign bundle 不是有效 JSON") from exc
    if not isinstance(bundle, dict):
        raise ValueError("Cosign bundle 顶层必须是对象")

    identity = os.getenv("SKILL_SQUARE_COSIGN_CERTIFICATE_IDENTITY_REGEXP", "").strip()
    issuer = os.getenv("SKILL_SQUARE_COSIGN_CERTIFICATE_OIDC_ISSUER", "").strip()
    if not identity or not issuer:
        return bundle, ProvenanceVerification(
            status="failed",
            verifier="cosign",
            verifier_version="unconfigured",
            identity=None,
            issuer=None,
            summary={"bundle_verification": True, "tlog_required": True},
            failure_code="trusted_identity_not_configured",
            failure_message="平台尚未配置可信证书身份和 OIDC issuer",
        )
    binary = shutil.which(os.getenv("SKILL_SQUARE_COSIGN_BINARY", "cosign"))
    if not binary:
        return bundle, ProvenanceVerification(
            status="failed",
            verifier="cosign",
            verifier_version="unavailable",
            identity=identity,
            issuer=issuer,
            summary={"bundle_verification": True, "tlog_required": True},
            failure_code="cosign_unavailable",
            failure_message="Cosign verifier 不可用",
        )

    with tempfile.TemporaryDirectory(prefix="skill-square-cosign-") as temp:
        home = Path(temp)
        artifact_path = home / "artifact.zip"
        bundle_path = home / "artifact.sigstore.json"
        artifact_path.write_bytes(artifact)
        bundle_path.write_bytes(bundle_bytes)
        environment = {
            "PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin",
            "HOME": str(home),
            "TMPDIR": str(home),
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "NO_COLOR": "1",
        }
        certificate_file = _certificate_file()
        if certificate_file:
            environment["SSL_CERT_FILE"] = certificate_file
        version_process = subprocess.run(
            [binary, "version"],
            env=environment,
            cwd=home,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=15,
            shell=False,
            check=False,
        )
        version_match = __import__("re").search(
            r"GitVersion:\s+v?(\d+\.\d+(?:\.\d+)?)",
            version_process.stdout + version_process.stderr,
        )
        version = version_match.group(1) if version_match else "unknown"
        try:
            process = subprocess.run(
                [
                    binary,
                    "verify-blob",
                    "--bundle",
                    str(bundle_path),
                    "--certificate-identity-regexp",
                    identity,
                    "--certificate-oidc-issuer",
                    issuer,
                    "--timeout",
                    "60s",
                    str(artifact_path),
                ],
                env=environment,
                cwd=home,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=75,
                shell=False,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return bundle, ProvenanceVerification(
                status="failed",
                verifier="cosign",
                verifier_version=version,
                identity=identity,
                issuer=issuer,
                summary={"bundle_verification": True, "tlog_required": True},
                failure_code="cosign_timeout",
                failure_message="Cosign 验证超时",
            )
    if process.returncode != 0:
        message = (process.stderr or process.stdout or "Cosign verification failed").strip()
        message = message.replace(str(home), "<verification-root>")
        return bundle, ProvenanceVerification(
            status="failed",
            verifier="cosign",
            verifier_version=version,
            identity=identity,
            issuer=issuer,
            summary={
                "bundle_verification": True,
                "tlog_required": True,
                "artifact_sha256": hashlib.sha256(artifact).hexdigest(),
            },
            failure_code="signature_verification_failed",
            failure_message=message[:1000],
        )
    return bundle, ProvenanceVerification(
        status="verified",
        verifier="cosign",
        verifier_version=version,
        identity=identity,
        issuer=issuer,
        summary={
            "bundle_verification": True,
            "tlog_required": True,
            "artifact_sha256": hashlib.sha256(artifact).hexdigest(),
            "bundle_sha256": hashlib.sha256(bundle_bytes).hexdigest(),
        },
    )
