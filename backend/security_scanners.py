from __future__ import annotations

import hashlib
import json
import os
import shutil
import socket
import struct
import subprocess
import tempfile
import time
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable
from zipfile import ZipFile

from backend.archive import MAX_FILES, MAX_SINGLE_FILE_BYTES, MAX_UNCOMPRESSED_BYTES


SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
SCANNER_STAGES = {
    "clamav": "malware",
    "gitleaks": "secrets",
    "semgrep": "static_analysis",
    "osv-scanner": "dependencies",
    "syft": "sbom",
}
SCANNER_EXPECTED_VERSIONS = {
    "clamav": "1.5.3",
    "gitleaks": "8.30.1",
    "semgrep": "1.170.0",
    "osv-scanner": "2.4.0",
    "syft": "1.49.0",
}


class ScannerUnavailable(RuntimeError):
    pass


class ScannerExecutionError(RuntimeError):
    pass


@dataclass(frozen=True)
class ScannerResult:
    scanner: str
    scanner_version: str
    rules_digest: str
    status: str
    findings: list[dict[str, Any]]
    summary: dict[str, Any]
    duration_ms: int
    artifacts: tuple["ScannerArtifact", ...] = ()


@dataclass(frozen=True)
class ScannerArtifact:
    artifact_type: str
    media_type: str
    content: bytes


def _fingerprint(scanner: str, rule_id: str, file_path: str, title: str) -> str:
    return hashlib.sha256(
        "\x00".join((scanner, rule_id, file_path, title)).encode("utf-8")
    ).hexdigest()


def finding(
    scanner: str,
    rule_id: str,
    severity: str,
    category: str,
    title: str,
    *,
    file_path: str = "",
    line_number: int | None = None,
    evidence_redacted: str = "",
    remediation: str = "",
    is_blocking: bool = False,
) -> dict[str, Any]:
    return {
        "scanner": scanner,
        "rule_id": rule_id[:200],
        "severity": severity,
        "category": category[:100],
        "file_path": file_path[:1000] or None,
        "line_number": line_number if line_number and line_number > 0 else None,
        "title": title[:500],
        "evidence_redacted": evidence_redacted[:1000],
        "remediation": remediation[:2000],
        "is_blocking": is_blocking,
        "fingerprint": _fingerprint(scanner, rule_id, file_path, title),
    }


def _result(
    scanner: str,
    version: str,
    rules_digest: str,
    findings: list[dict[str, Any]],
    started: float,
    artifacts: tuple[ScannerArtifact, ...] = (),
    **summary: Any,
) -> ScannerResult:
    if any(item["is_blocking"] for item in findings):
        status = "blocked"
    elif any(SEVERITY_ORDER[item["severity"]] >= SEVERITY_ORDER["medium"] for item in findings):
        status = "review_required"
    else:
        status = "passed"
    counts = {
        severity: sum(1 for item in findings if item["severity"] == severity)
        for severity in SEVERITY_ORDER
    }
    return ScannerResult(
        scanner=scanner,
        scanner_version=version,
        rules_digest=rules_digest,
        status=status,
        findings=findings,
        summary={
            "finding_count": len(findings),
            "blocking_finding_count": sum(1 for item in findings if item["is_blocking"]),
            "severity_counts": counts,
            **summary,
        },
        duration_ms=max(0, round((time.monotonic() - started) * 1000)),
        artifacts=artifacts,
    )


def skipped_result(scanner: str, reason: str) -> ScannerResult:
    return ScannerResult(
        scanner=scanner,
        scanner_version="unavailable",
        rules_digest="sha256:" + ("0" * 64),
        status="skipped",
        findings=[],
        summary={"reason": reason[:500], "finding_count": 0},
        duration_ms=0,
    )


def failed_result(scanner: str, reason: str) -> ScannerResult:
    return ScannerResult(
        scanner=scanner,
        scanner_version="unknown",
        rules_digest="sha256:" + ("0" * 64),
        status="failed",
        findings=[],
        summary={"failure": reason[:500], "finding_count": 0},
        duration_ms=0,
    )


def securely_extract(content: bytes, destination: Path) -> None:
    """Extract an archive already accepted by inspect_zip without extractall()."""

    destination.mkdir(mode=0o700, parents=True, exist_ok=False)
    total = 0
    count = 0
    with ZipFile(__import__("io").BytesIO(content)) as archive:
        for entry in archive.infolist():
            count += 1
            total += int(entry.file_size)
            if count > MAX_FILES or total > MAX_UNCOMPRESSED_BYTES:
                raise ScannerExecutionError("archive exceeded extraction limits")
            relative = Path(*entry.filename.replace("\\", "/").rstrip("/").split("/"))
            target = destination / relative
            if not target.resolve().is_relative_to(destination.resolve()):
                raise ScannerExecutionError("archive path escaped extraction root")
            if entry.is_dir():
                target.mkdir(mode=0o700, parents=True, exist_ok=True)
                continue
            if entry.file_size > MAX_SINGLE_FILE_BYTES:
                raise ScannerExecutionError("archive member exceeded per-file limit")
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with archive.open(entry, "r") as source, target.open("xb") as output:
                copied = shutil.copyfileobj(source, output, length=64 * 1024)
                del copied
            target.chmod(0o400)


def _clean_environment(home: Path) -> dict[str, str]:
    path = os.getenv(
        "SKILL_SQUARE_SECURITY_SCANNER_PATH",
        "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin",
    )
    environment = {
        "PATH": path,
        "HOME": str(home),
        "TMPDIR": str(home),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "NO_COLOR": "1",
        "SEMGREP_SEND_METRICS": "off",
        "SEMGREP_ENABLE_VERSION_CHECK": "0",
        "SYFT_CHECK_FOR_APP_UPDATE": "false",
    }
    for certificate_path in (
        "/opt/homebrew/etc/ca-certificates/cert.pem",
        "/etc/ssl/cert.pem",
    ):
        if Path(certificate_path).is_file():
            environment["SSL_CERT_FILE"] = certificate_path
            environment["REQUESTS_CA_BUNDLE"] = certificate_path
            break
    return environment


def _binary(scanner: str) -> str:
    env_name = "SKILL_SQUARE_" + scanner.upper().replace("-", "_") + "_BINARY"
    configured = os.getenv(env_name, scanner)
    resolved = shutil.which(configured)
    if not resolved:
        raise ScannerUnavailable(f"{scanner} binary is unavailable")
    return resolved


def _safe_relative_path(value: str, root: Path) -> str:
    candidate = Path(value)
    try:
        if candidate.is_absolute():
            return candidate.resolve().relative_to(root.resolve()).as_posix()
    except (OSError, ValueError):
        return candidate.name[:500]
    normalized = candidate.as_posix().lstrip("./")
    return normalized[:1000]


def _safe_scanner_error(exc: Exception, *, root: Path, home: Path) -> str:
    message = str(exc)
    for sensitive_path, replacement in (
        (str(root), "<artifact>"),
        (str(home), "<scan-workspace>"),
    ):
        message = message.replace(sensitive_path, replacement)
    return message[:500]


def _run(
    argv: list[str],
    *,
    home: Path,
    timeout: int,
    accepted_codes: Iterable[int] = (0,),
    environment_overrides: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    environment = _clean_environment(home)
    if environment_overrides:
        environment.update(environment_overrides)
    try:
        completed = subprocess.run(
            argv,
            cwd=home,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            shell=False,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ScannerExecutionError(f"scanner timed out after {timeout}s") from exc
    if completed.returncode not in set(accepted_codes):
        message = (completed.stderr or completed.stdout or "scanner failed").strip()[:1000]
        raise ScannerExecutionError(message)
    return completed


def _version(binary: str, scanner: str, home: Path) -> str:
    completed = _run([binary, "--version"], home=home, timeout=10)
    output = (completed.stdout or completed.stderr).strip()
    digits = __import__("re").search(r"\d+\.\d+(?:\.\d+)?", output)
    version = digits.group(0) if digits else "unknown"
    expected = os.getenv(
        "SKILL_SQUARE_" + scanner.upper().replace("-", "_") + "_EXPECTED_VERSION",
        SCANNER_EXPECTED_VERSIONS.get(scanner, ""),
    ).strip()
    strict = (
        os.getenv("SKILL_SQUARE_ENV", "development").strip().lower() == "production"
        or os.getenv("SKILL_SQUARE_SECURITY_STRICT_VERSIONS", "0") == "1"
    )
    if strict and expected and version != expected:
        raise ScannerUnavailable(f"{scanner} version {version} does not match required {expected}")
    return version


def scan_clamav(content: bytes) -> ScannerResult:
    started = time.monotonic()
    host = os.getenv("SKILL_SQUARE_CLAMAV_HOST", "127.0.0.1")
    port = int(os.getenv("SKILL_SQUARE_CLAMAV_PORT", "3310"))
    timeout = int(os.getenv("SKILL_SQUARE_CLAMAV_TIMEOUT_SECONDS", "60"))
    try:
        with socket.create_connection((host, port), timeout=5) as connection:
            connection.settimeout(timeout)
            connection.sendall(b"zVERSION\0")
            version_reply = connection.recv(4096).decode("utf-8", "replace")
        with socket.create_connection((host, port), timeout=5) as connection:
            connection.settimeout(timeout)
            connection.sendall(b"zINSTREAM\0")
            for offset in range(0, len(content), 64 * 1024):
                chunk = content[offset : offset + 64 * 1024]
                connection.sendall(struct.pack(">I", len(chunk)) + chunk)
            connection.sendall(struct.pack(">I", 0))
            reply = connection.recv(8192).decode("utf-8", "replace").strip("\0\r\n ")
    except (OSError, ValueError) as exc:
        raise ScannerUnavailable(f"clamav daemon is unavailable: {exc}") from exc
    match = __import__("re").search(r"ClamAV\s+(\d+\.\d+(?:\.\d+)?)", version_reply)
    version = match.group(1) if match else "unknown"
    expected = os.getenv("SKILL_SQUARE_CLAMAV_EXPECTED_VERSION", "1.5.3").strip()
    strict = (
        os.getenv("SKILL_SQUARE_ENV", "development").strip().lower() == "production"
        or os.getenv("SKILL_SQUARE_SECURITY_STRICT_VERSIONS", "0") == "1"
    )
    if strict and expected and version != expected:
        raise ScannerUnavailable(
            f"clamav version {version} does not match required {expected}"
        )
    findings: list[dict[str, Any]] = []
    if reply.endswith(" FOUND"):
        signature = reply.rsplit(":", 1)[-1].removesuffix(" FOUND").strip()
        findings.append(
            finding(
                "clamav",
                "malware.detected",
                "critical",
                "malware",
                "制品命中恶意软件特征",
                evidence_redacted=f"ClamAV signature: {signature}",
                remediation="删除恶意或可疑文件，重新构建并提交全新的制品。",
                is_blocking=True,
            )
        )
    elif not reply.endswith(" OK"):
        raise ScannerExecutionError(f"unexpected clamav response: {reply[:500]}")
    return _result(
        "clamav",
        version,
        "signature-db:" + hashlib.sha256(version_reply.encode()).hexdigest(),
        findings,
        started,
        daemon_reply=reply[:500],
    )


def scan_gitleaks(root: Path, home: Path) -> ScannerResult:
    started = time.monotonic()
    binary = _binary("gitleaks")
    version = _version(binary, "gitleaks", home)
    report = home / "gitleaks.json"
    completed = _run(
        [
            binary,
            "dir",
            str(root),
            "--no-banner",
            "--redact=100",
            "--report-format=json",
            f"--report-path={report}",
            "--exit-code=1",
        ],
        home=home,
        timeout=120,
        accepted_codes=(0, 1),
    )
    del completed
    try:
        raw = json.loads(report.read_text("utf-8")) if report.exists() else []
    except (OSError, json.JSONDecodeError) as exc:
        raise ScannerExecutionError("gitleaks produced invalid JSON") from exc
    findings = []
    for item in raw if isinstance(raw, list) else []:
        rule = str(item.get("RuleID") or "secret.detected")
        file_path = _safe_relative_path(str(item.get("File") or ""), root)
        findings.append(
            finding(
                "gitleaks",
                rule,
                "high",
                "secret",
                "制品疑似包含凭据或敏感令牌",
                file_path=file_path,
                line_number=int(item.get("StartLine") or 0) or None,
                evidence_redacted=f"规则 {rule} 命中；Secret 与 Match 已永久隐藏。",
                remediation="立即撤销泄漏凭据，从 Git 历史与制品中移除，并改用运行时 Secret。",
                is_blocking=True,
            )
        )
    return _result(
        "gitleaks",
        version,
        "builtin-rules:" + hashlib.sha256(version.encode()).hexdigest(),
        findings,
        started,
        redaction="100%",
    )


def scan_semgrep(root: Path, home: Path, rules_path: Path) -> ScannerResult:
    started = time.monotonic()
    binary = _binary("semgrep")
    version = _version(binary, "semgrep", home)
    rules_digest = "sha256:" + hashlib.sha256(rules_path.read_bytes()).hexdigest()
    completed = _run(
        [
            binary,
            "scan",
            "--config",
            str(rules_path),
            "--json",
            "--metrics=off",
            "--disable-version-check",
            "--timeout",
            "15",
            "--max-target-bytes",
            str(MAX_SINGLE_FILE_BYTES),
            str(root),
        ],
        home=home,
        timeout=180,
        accepted_codes=(0,),
    )
    try:
        raw = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise ScannerExecutionError("semgrep produced invalid JSON") from exc
    findings = []
    for item in raw.get("results", []) if isinstance(raw, dict) else []:
        extra = item.get("extra") or {}
        metadata = extra.get("metadata") or {}
        raw_severity = str(extra.get("severity") or "WARNING").upper()
        severity = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}.get(raw_severity, "medium")
        blocking = bool(metadata.get("skill_square_blocking", severity == "high"))
        rule_id = str(item.get("check_id") or "static-analysis")
        if "skill-square." in rule_id:
            rule_id = "skill-square." + rule_id.rsplit("skill-square.", 1)[-1]
        findings.append(
            finding(
                "semgrep",
                rule_id,
                severity,
                str(metadata.get("category") or "static_analysis"),
                str(extra.get("message") or "静态分析命中风险模式"),
                file_path=_safe_relative_path(str(item.get("path") or ""), root),
                line_number=int((item.get("start") or {}).get("line") or 0) or None,
                evidence_redacted="仅记录规则、路径和行号；源代码片段未写入报告。",
                remediation=str(metadata.get("remediation") or "移除危险调用，改用平台受治理能力。"),
                is_blocking=blocking,
            )
        )
    return _result("semgrep", version, rules_digest, findings, started)


def scan_osv(root: Path, home: Path) -> ScannerResult:
    started = time.monotonic()
    binary = _binary("osv-scanner")
    version = _version(binary, "osv-scanner", home)
    cache_home = os.getenv("SKILL_SQUARE_OSV_CACHE_HOME", "").strip()
    if not cache_home or not Path(cache_home).is_dir():
        raise ScannerUnavailable("OSV offline database cache is not configured")
    database_files = list(Path(cache_home).rglob("all.zip"))
    if not database_files:
        raise ScannerUnavailable("OSV offline database cache is empty")
    database_updated_at = max(item.stat().st_mtime for item in database_files)
    max_age_hours = int(os.getenv("SKILL_SQUARE_OSV_MAX_DATABASE_AGE_HOURS", "72"))
    if time.time() - database_updated_at > max_age_hours * 3600:
        raise ScannerUnavailable("OSV offline database cache is stale")
    argv = [
        binary,
        "scan",
        "source",
        "--offline",
        "--offline-vulnerabilities",
        "--no-resolve",
        "--allow-no-lockfiles",
        "-r",
        "--format",
        "json",
        str(root),
    ]
    completed = _run(
        argv,
        home=home,
        timeout=180,
        accepted_codes=(0, 1),
        environment_overrides={
            "HOME": cache_home,
            "XDG_CACHE_HOME": str(Path(cache_home) / ".cache"),
        },
    )
    try:
        raw = json.loads(completed.stdout or "{}")
    except json.JSONDecodeError as exc:
        raise ScannerExecutionError("osv-scanner produced invalid JSON") from exc
    findings: list[dict[str, Any]] = []
    results = raw.get("results", []) if isinstance(raw, dict) else []
    for result in results:
        source = result.get("source") or {}
        source_path = _safe_relative_path(str(source.get("path") or ""), root)
        packages = result.get("packages", [])
        for package in packages if isinstance(packages, list) else []:
            package_info = package.get("package") or {}
            name = str(package_info.get("name") or "unknown")
            version_text = str(package_info.get("version") or "unknown")
            vulnerabilities = package.get("vulnerabilities", []) or []
            groups = package.get("groups", []) or []
            grouped = groups if groups else [
                {"ids": [item.get("id")], "max_severity": ""}
                for item in vulnerabilities
            ]
            for group in grouped:
                ids = [str(item) for item in (group.get("ids") or []) if item]
                vuln_id = ids[0] if ids else "OSV"
                try:
                    score = float(group.get("max_severity") or 0)
                except (TypeError, ValueError):
                    score = 0
                severity = (
                    "critical"
                    if score >= 9
                    else "high"
                    if score >= 7
                    else "medium"
                    if score >= 4
                    else "low"
                    if score > 0
                    else "medium"
                )
                findings.append(
                    finding(
                        "osv-scanner",
                        vuln_id,
                        severity,
                        "dependency_vulnerability",
                        f"依赖 {name}@{version_text} 命中已知漏洞 {vuln_id}",
                        file_path=source_path,
                        evidence_redacted=(
                            f"OSV ID: {vuln_id}; dependency: {name}@{version_text}; "
                            f"CVSS: {score:g}" if score else
                            f"OSV ID: {vuln_id}; dependency: {name}@{version_text}"
                        ),
                        remediation="升级到修复版本并重新生成锁文件；平台不会自动执行包管理器修复命令。",
                        is_blocking=severity in {"critical", "high"},
                    )
                )
    return _result(
        "osv-scanner",
        version,
        "osv-db:" + hashlib.sha256(str(raw.get("experimental_config", "")).encode()).hexdigest(),
        findings,
        started,
        offline=True,
        database_updated_at_epoch=round(database_updated_at),
        database_archive_count=len(database_files),
    )


def scan_syft(root: Path, home: Path) -> ScannerResult:
    started = time.monotonic()
    binary = _binary("syft")
    version = _version(binary, "syft", home)
    completed = _run(
        [binary, f"dir:{root}", "-o", "cyclonedx-json"],
        home=home,
        timeout=180,
    )
    try:
        sbom = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise ScannerExecutionError("syft produced invalid CycloneDX JSON") from exc
    components = sbom.get("components", []) if isinstance(sbom, dict) else []
    digest = "sha256:" + hashlib.sha256(completed.stdout.encode()).hexdigest()
    return _result(
        "syft",
        version,
        "catalogers:" + hashlib.sha256(version.encode()).hexdigest(),
        [],
        started,
        sbom_format="CycloneDX",
        sbom_sha256=digest,
        component_count=len(components),
        components=[
            {
                "name": str(item.get("name") or "")[:200],
                "version": str(item.get("version") or "")[:100],
                "purl": str(item.get("purl") or "")[:500],
            }
            for item in components[:200]
        ],
        components_truncated=len(components) > 200,
        artifacts=(
            ScannerArtifact(
                artifact_type="cyclonedx_sbom",
                media_type="application/vnd.cyclonedx+json",
                content=completed.stdout.encode("utf-8"),
            ),
        ),
    )


def run_external_scanners(
    content: bytes,
    *,
    enabled: set[str],
    required: set[str],
    rules_path: Path,
) -> list[ScannerResult]:
    results: list[ScannerResult] = []
    if not enabled:
        return results
    with tempfile.TemporaryDirectory(prefix="skill-square-scan-") as temp:
        home = Path(temp)
        root = home / "artifact"
        securely_extract(content, root)
        adapters = {
            "clamav": lambda: scan_clamav(content),
            "gitleaks": lambda: scan_gitleaks(root, home),
            "semgrep": lambda: scan_semgrep(root, home, rules_path),
            "osv-scanner": lambda: scan_osv(root, home),
            "syft": lambda: scan_syft(root, home),
        }
        for scanner in sorted(enabled):
            adapter = adapters.get(scanner)
            if not adapter:
                if scanner in required:
                    raise ScannerUnavailable(f"unknown required scanner: {scanner}")
                results.append(skipped_result(scanner, "scanner adapter is not registered"))
                continue
            try:
                results.append(adapter())
            except ScannerUnavailable as exc:
                safe_error = _safe_scanner_error(exc, root=root, home=home)
                if scanner in required:
                    raise ScannerUnavailable(safe_error) from exc
                results.append(
                    skipped_result(
                        scanner,
                        safe_error,
                    )
                )
            except ScannerExecutionError as exc:
                safe_error = _safe_scanner_error(exc, root=root, home=home)
                if scanner in required:
                    raise ScannerExecutionError(safe_error) from exc
                results.append(
                    failed_result(
                        scanner,
                        safe_error,
                    )
                )
    return results


def scanner_health(scanner: str, rules_path: Path) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="skill-square-health-") as temp:
        home = Path(temp)
        try:
            if scanner == "clamav":
                host = os.getenv("SKILL_SQUARE_CLAMAV_HOST", "127.0.0.1")
                port = int(os.getenv("SKILL_SQUARE_CLAMAV_PORT", "3310"))
                with socket.create_connection((host, port), timeout=3) as conn:
                    conn.sendall(b"zPING\0")
                    reply = conn.recv(128).decode("utf-8", "replace").strip("\0\r\n ")
                if reply != "PONG":
                    raise ScannerExecutionError(f"unexpected reply: {reply}")
                with socket.create_connection((host, port), timeout=3) as conn:
                    conn.sendall(b"zVERSION\0")
                    version_reply = conn.recv(512).decode("utf-8", "replace").strip("\0\r\n ")
                return {
                    "scanner": scanner,
                    "status": "ready",
                    "version": version_reply[:200],
                }
            if scanner == "semgrep" and not rules_path.is_file():
                raise ScannerUnavailable("local Semgrep rules are missing")
            binary = _binary(scanner)
            result = {
                "scanner": scanner,
                "status": "ready",
                "version": _version(binary, scanner, home),
                "binary": binary,
            }
            if scanner == "osv-scanner":
                cache_value = os.getenv("SKILL_SQUARE_OSV_CACHE_HOME", "").strip()
                cache_home = Path(cache_value) if cache_value else None
                databases = (
                    list(cache_home.rglob("all.zip"))
                    if cache_home and cache_home.is_dir()
                    else []
                )
                if not databases:
                    raise ScannerUnavailable("OSV offline database cache is empty")
                updated_at = max(item.stat().st_mtime for item in databases)
                max_age_hours = int(os.getenv("SKILL_SQUARE_OSV_MAX_DATABASE_AGE_HOURS", "72"))
                if time.time() - updated_at > max_age_hours * 3600:
                    raise ScannerUnavailable("OSV offline database cache is stale")
                result["database_updated_at_epoch"] = round(updated_at)
                result["database_archive_count"] = len(databases)
            return result
        except (ScannerUnavailable, ScannerExecutionError, OSError, ValueError) as exc:
            return {"scanner": scanner, "status": "unavailable", "detail": str(exc)[:500]}


@lru_cache(maxsize=128)
def cached_scanner_health(
    scanner: str,
    rules_path: str,
    time_window: int,
) -> dict[str, Any]:
    del time_window
    return scanner_health(scanner, Path(rules_path))
