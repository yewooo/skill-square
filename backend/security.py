from __future__ import annotations

import hashlib
import json
import re
import secrets
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Iterable


SECURITY_POLICY_VERSION = "skill-security-v2"
STRUCTURAL_SCANNER = "skill-square-archive"
STRUCTURAL_SCANNER_VERSION = "1.0.0"
STRUCTURAL_RULE_IDS = (
    "archive.validated",
    "script.dangerous-command",
    "script.shell-execution",
    "script.network-egress",
    "script.environment-access",
    "script.secret-request",
    "artifact.contains-script",
    "artifact.dependency-manifest",
    "artifact.binary-content",
)
STRUCTURAL_RULES_DIGEST = "sha256:" + hashlib.sha256(
    "\n".join(STRUCTURAL_RULE_IDS).encode("utf-8")
).hexdigest()
SCANNER_BUNDLE_DIGEST = "sha256:" + hashlib.sha256(
    json.dumps(
        {
            "policy": SECURITY_POLICY_VERSION,
            "scanners": [
                {
                    "name": STRUCTURAL_SCANNER,
                    "version": STRUCTURAL_SCANNER_VERSION,
                    "rules_digest": STRUCTURAL_RULES_DIGEST,
                },
                {"name": "clamav", "version": "1.5.3"},
                {"name": "gitleaks", "version": "8.30.1"},
                {"name": "semgrep", "version": "1.170.0"},
                {"name": "osv-scanner", "version": "2.4.0"},
                {"name": "syft", "version": "1.49.0"},
            ],
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
).hexdigest()

APPROVABLE_SECURITY_STATUSES = {"passed", "review_required"}
SEVERITY_ORDER = {
    "unknown": -1,
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


class SecurityPolicyError(RuntimeError):
    def __init__(self, message: str, *, code: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class SecurityEvaluation:
    verdict: str
    risk_level: str
    scanner_status: str
    findings: list[dict[str, Any]]
    summary: dict[str, Any]


def _public_id() -> str:
    return f"sec_{secrets.token_urlsafe(18).replace('-', '').replace('_', '')[:24]}"


def _fingerprint(scanner: str, rule_id: str, file_path: str, title: str) -> str:
    value = "\x00".join((scanner, rule_id, file_path, title))
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _finding(
    rule_id: str,
    severity: str,
    category: str,
    title: str,
    *,
    evidence_redacted: str = "",
    remediation: str = "",
    is_blocking: bool = False,
    file_path: str = "",
    line_number: int | None = None,
) -> dict[str, Any]:
    return {
        "scanner": STRUCTURAL_SCANNER,
        "rule_id": rule_id,
        "severity": severity,
        "category": category,
        "file_path": file_path or None,
        "line_number": line_number,
        "title": title,
        "evidence_redacted": evidence_redacted[:1000],
        "remediation": remediation[:2000],
        "is_blocking": is_blocking,
        "fingerprint": _fingerprint(STRUCTURAL_SCANNER, rule_id, file_path, title),
    }


def evaluate_structural_security(inspected: dict[str, Any]) -> SecurityEvaluation:
    """Convert the deterministic ZIP inspection into governed security findings.

    This adapter never executes a Skill. It only evaluates the immutable result
    returned by ``inspect_zip`` and produces redacted, policy-versioned findings.
    """

    scan = dict(inspected.get("scan_summary") or {})
    files = list(inspected.get("files") or [])
    findings: list[dict[str, Any]] = []

    dangerous_commands = int(scan.get("dangerous_commands") or 0)
    if dangerous_commands:
        findings.append(
            _finding(
                "script.dangerous-command",
                "high",
                "dangerous_execution",
                "脚本包含危险的下载或删除命令模式",
                evidence_redacted=f"检测到 {dangerous_commands} 处危险命令模式，原始命令已隐藏。",
                remediation="删除下载即执行、递归删除等危险命令，改用受控工具和固定输入。",
                is_blocking=True,
            )
        )

    if bool(scan.get("shell_access")):
        findings.append(
            _finding(
                "script.shell-execution",
                "high",
                "dangerous_execution",
                "脚本尝试启动子进程或系统 Shell",
                evidence_redacted="检测到 subprocess、os.system、shell=true 或 child_process 模式。",
                remediation="第一版不接受任意 Shell 执行；将能力改造成固定 OpenSandbox 入口点。",
                is_blocking=True,
            )
        )

    if scan.get("network_access") == "review" or bool(scan.get("script_network_requested")):
        findings.append(
            _finding(
                "script.network-egress",
                "medium",
                "capability_request",
                "脚本声明或使用网络访问",
                evidence_redacted="检测到直接网络访问模式；未执行网络请求。",
                remediation="说明访问目标和必要性；运行时仍必须由 Agent 与 Sandbox 策略显式授权。",
            )
        )

    if int(scan.get("env_vars") or 0):
        findings.append(
            _finding(
                "script.environment-access",
                "medium",
                "secret_access",
                "脚本读取环境变量",
                evidence_redacted="检测到环境变量读取模式；变量值未读取、未保存。",
                remediation="列出所需变量名，避免读取整个环境；Secret 必须由运行时按名称授权。",
            )
        )

    requested_secret_names = list(scan.get("script_secret_names") or [])
    if requested_secret_names:
        findings.append(
            _finding(
                "script.secret-request",
                "medium",
                "secret_access",
                "Skill 请求运行时 Secret",
                evidence_redacted=f"声明了 {len(requested_secret_names)} 个 Secret 名称，名称和值均不公开。",
                remediation="确认 Secret 的最小权限和使用范围；第一版脚本执行策略默认不授予 Secret。",
            )
        )

    script_count = int(scan.get("script_count") or 0)
    if script_count:
        findings.append(
            _finding(
                "artifact.contains-script",
                "low",
                "executable_content",
                "制品包含脚本代码",
                evidence_redacted=f"共 {script_count} 个入口候选或辅助模块；扫描阶段未执行任何脚本。",
                remediation="内容可以安装；只有冻结执行配置中的固定入口才能获得 OpenSandbox 运行授权。",
            )
        )

    dependencies = list(scan.get("dependencies") or [])
    if dependencies:
        findings.append(
            _finding(
                "artifact.dependency-manifest",
                "info",
                "dependency",
                "制品包含依赖声明",
                evidence_redacted=f"发现 {len(dependencies)} 条依赖声明；依赖安装未执行。",
                remediation="后续由 OSV-Scanner 对锁文件和依赖清单执行漏洞匹配。",
            )
        )

    binary_count = sum(
        1
        for item in files
        if item.get("media_type") == "application/octet-stream"
        and item.get("file_kind") not in {"asset"}
    )
    if binary_count:
        findings.append(
            _finding(
                "artifact.binary-content",
                "medium",
                "opaque_content",
                "制品包含无法直接审阅的二进制内容",
                evidence_redacted=f"发现 {binary_count} 个非资产二进制文件。",
                remediation="移除不必要的二进制文件，或提供来源、摘要和可复现构建说明。",
            )
        )

    risk_level = "info"
    if findings:
        risk_level = max(
            (item["severity"] for item in findings),
            key=lambda value: SEVERITY_ORDER[value],
        )
    if any(item["is_blocking"] for item in findings):
        verdict = "blocked"
        scanner_status = "blocked"
    elif any(SEVERITY_ORDER[item["severity"]] >= SEVERITY_ORDER["medium"] for item in findings):
        verdict = "review_required"
        scanner_status = "review_required"
    else:
        verdict = "passed"
        scanner_status = "passed"

    summary = {
        "policy_version": SECURITY_POLICY_VERSION,
        "scanner_bundle_digest": SCANNER_BUNDLE_DIGEST,
        "stages": {
            "structural": scanner_status,
            "malware": "not_configured",
            "secrets": "not_configured",
            "static_analysis": "not_configured",
            "dependencies": "not_configured",
        },
        "file_count": len(files),
        "finding_count": len(findings),
        "blocking_finding_count": sum(1 for item in findings if item["is_blocking"]),
        "severity_counts": {
            severity: sum(1 for item in findings if item["severity"] == severity)
            for severity in ("critical", "high", "medium", "low", "info")
        },
        "runtime_policy": inspected.get("runtime_policy"),
        "install_policy": inspected.get("install_policy"),
        "content_mode": inspected.get("content_mode"),
        "execution_policy": inspected.get("execution_policy"),
        "skill_type": inspected.get("skill_type"),
    }
    return SecurityEvaluation(verdict, risk_level, scanner_status, findings, summary)


def queue_security_scan(
    conn,
    submission: dict[str, Any],
    *,
    trigger_type: str,
    requested_by_id: int | None,
) -> dict[str, Any]:
    artifact_sha256 = str(submission.get("artifact_sha256") or "")
    if not re.fullmatch(r"[0-9a-f]{64}", artifact_sha256):
        raise SecurityPolicyError(
            "当前提交没有可扫描的固定制品",
            code="security_artifact_unavailable",
        )

    active = conn.execute(
        """
        select *
        from skill_square.security_scan_runs
        where submission_id = %s and artifact_sha256 = %s
          and status in ('queued', 'running')
        order by id desc limit 1
        """,
        (submission["id"], artifact_sha256),
    ).fetchone()
    if active:
        conn.execute(
            """
            update skill_square.submissions
            set security_status = case when %s = 'running' then 'running' else 'queued' end,
                security_verdict = 'pending', security_risk_level = 'unknown',
                security_policy_version = %s, latest_security_scan_run_id = %s
            where id = %s
            """,
            (active["status"], active["policy_version"], active["id"], submission["id"]),
        )
        return dict(active)

    run = conn.execute(
        """
        insert into skill_square.security_scan_runs (
          public_id, submission_id, artifact_sha256, trigger_type,
          policy_version, scanner_bundle_digest, requested_by_id
        ) values (%s, %s, %s, %s, %s, %s, %s)
        returning *
        """,
        (
            _public_id(),
            submission["id"],
            artifact_sha256,
            trigger_type,
            SECURITY_POLICY_VERSION,
            SCANNER_BUNDLE_DIGEST,
            requested_by_id,
        ),
    ).fetchone()
    conn.execute(
        "insert into skill_square.security_scan_jobs (scan_run_id) values (%s)",
        (run["id"],),
    )
    conn.execute(
        """
        update skill_square.submissions
        set security_status = 'queued', security_verdict = 'pending',
            security_risk_level = 'unknown', security_policy_version = %s,
            security_scanned_artifact_sha256 = null,
            latest_security_scan_run_id = %s
        where id = %s
        """,
        (SECURITY_POLICY_VERSION, run["id"], submission["id"]),
    )
    return dict(run)


def mark_submission_security_stale(conn, submission_id: int) -> None:
    conn.execute(
        """
        update skill_square.submissions
        set security_status = 'stale', security_verdict = 'pending',
            security_risk_level = 'unknown', security_scanned_artifact_sha256 = null
        where id = %s
        """,
        (submission_id,),
    )


def assert_submission_security_approvable(submission: dict[str, Any]) -> None:
    artifact_sha256 = str(submission.get("artifact_sha256") or "")
    scanned_sha256 = str(submission.get("security_scanned_artifact_sha256") or "")
    security_status = str(submission.get("security_status") or "not_scanned")

    if not artifact_sha256:
        raise SecurityPolicyError(
            "提交还没有固定制品，不能批准发布",
            code="security_artifact_unavailable",
        )
    if scanned_sha256 != artifact_sha256:
        raise SecurityPolicyError(
            "当前制品尚未完成对应摘要的安全扫描",
            code="security_scan_stale",
        )
    if security_status == "blocked":
        raise SecurityPolicyError(
            "安全扫描存在阻断风险，不能批准发布",
            code="security_scan_blocked",
        )
    if security_status == "failed":
        raise SecurityPolicyError(
            "安全扫描失败，不能按安全通过处理",
            code="security_scan_failed",
        )
    if security_status not in APPROVABLE_SECURITY_STATUSES:
        raise SecurityPolicyError(
            "安全扫描尚未完成，不能批准发布",
            code="security_scan_incomplete",
        )


def _serialize_datetime(value: Any) -> Any:
    if isinstance(value, datetime):
        return value
    return value


def load_security_report(
    conn,
    *,
    submission_id: int,
    include_history: bool = False,
) -> dict[str, Any] | None:
    run = conn.execute(
        """
        select r.*
        from skill_square.security_scan_runs r
        join skill_square.submissions s on s.latest_security_scan_run_id = r.id
        where s.id = %s
        """,
        (submission_id,),
    ).fetchone()
    if not run:
        return None
    scanners = conn.execute(
        """
        select scanner, scanner_version, rules_digest, status, finding_count,
               summary, started_at, completed_at
        from skill_square.security_scanner_results
        where scan_run_id = %s order by id
        """,
        (run["id"],),
    ).fetchall()
    findings = conn.execute(
        """
        select scanner, rule_id, severity, category, file_path, line_number,
               title, evidence_redacted, remediation, is_blocking,
               fingerprint, resolution_status, created_at
        from skill_square.security_findings
        where scan_run_id = %s
        order by
          case severity
            when 'critical' then 5 when 'high' then 4 when 'medium' then 3
            when 'low' then 2 else 1
          end desc,
          id
        """,
        (run["id"],),
    ).fetchall()
    payload: dict[str, Any] = {
        "scan_run_id": run["public_id"],
        "artifact_digest": f"sha256:{run['artifact_sha256']}",
        "status": run["status"],
        "verdict": run["verdict"],
        "risk_level": run["risk_level"],
        "policy_version": run["policy_version"],
        "scanner_bundle_digest": run["scanner_bundle_digest"],
        "trigger_type": run["trigger_type"],
        "summary": run["summary"] or {},
        "failure": (
            {
                "code": run["failure_code"],
                "message": run["failure_message"],
            }
            if run["failure_code"]
            else None
        ),
        "started_at": _serialize_datetime(run["started_at"]),
        "completed_at": _serialize_datetime(run["completed_at"]),
        "created_at": _serialize_datetime(run["created_at"]),
        "scanners": [dict(item) for item in scanners],
        "findings": [dict(item) for item in findings],
    }
    attestations = conn.execute(
        """
        select public_id, attestation_type, verification_status, verifier,
               verifier_version, bundle_sha256, verified_identity, verified_issuer,
               verification_summary, failure_code, failure_message,
               verified_at, created_at
        from skill_square.security_attestations
        where submission_id = %s and artifact_sha256 = %s
        order by created_at desc
        """,
        (submission_id, run["artifact_sha256"]),
    ).fetchall()
    payload["attestations"] = [dict(item) for item in attestations]
    dynamic = conn.execute(
        """
        select public_id, status, required_isolation, runner, policy_version,
               result_summary, failure_code, failure_message,
               started_at, completed_at, created_at
        from skill_square.security_dynamic_analysis_requests
        where submission_id = %s and artifact_sha256 = %s
        order by created_at desc limit 1
        """,
        (submission_id, run["artifact_sha256"]),
    ).fetchone()
    payload["dynamic_analysis"] = dict(dynamic) if dynamic else None
    scan_artifacts = conn.execute(
        """
        select scanner, artifact_type, media_type, sha256, size_bytes, created_at
        from skill_square.security_scan_artifacts
        where scan_run_id = %s
        order by scanner, artifact_type
        """,
        (run["id"],),
    ).fetchall()
    payload["scan_artifacts"] = [
        dict(item) | {"digest": f"sha256:{item['sha256']}"}
        for item in scan_artifacts
    ]
    if include_history:
        history = conn.execute(
            """
            select public_id, artifact_sha256, status, verdict, risk_level,
                   trigger_type, policy_version, created_at, completed_at
            from skill_square.security_scan_runs
            where submission_id = %s
            order by created_at desc, id desc
            limit 20
            """,
            (submission_id,),
        ).fetchall()
        payload["history"] = [dict(item) for item in history]
    return payload


def public_security_summary(report: dict[str, Any] | None) -> dict[str, Any]:
    if not report:
        return {
            "status": "not_scanned",
            "verdict": "pending",
            "risk_level": "unknown",
            "automated_scan_passed": False,
            "policy_version": None,
            "scanned_at": None,
        }
    return {
        "status": report["status"],
        "verdict": report["verdict"],
        "risk_level": report["risk_level"],
        "automated_scan_passed": (
            report["status"] == "completed"
            and report["verdict"] in {"passed", "review_required"}
        ),
        "policy_version": report["policy_version"],
        "scanned_at": report["completed_at"],
        "scanner_statuses": {
            item["scanner"]: item["status"]
            for item in report.get("scanners", [])
        },
        "provenance_verified": any(
            item.get("verification_status") == "verified"
            for item in report.get("attestations", [])
        ),
        "dynamic_analysis_status": (
            (report.get("dynamic_analysis") or {}).get("status")
        ),
    }


def highest_severity(findings: Iterable[dict[str, Any]]) -> str:
    values = [str(item.get("severity") or "unknown") for item in findings]
    return max(values or ["info"], key=lambda value: SEVERITY_ORDER.get(value, -1))
