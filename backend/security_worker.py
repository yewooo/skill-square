from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import secrets
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from fastapi import HTTPException


PROJECT_ROOT = Path(__file__).resolve().parents[1]
load_dotenv(PROJECT_ROOT / ".env")

from backend.archive import inspect_zip
from backend.db import close_pool, connection, open_pool
from backend.object_store import (
    ObjectStorageError,
    ObjectStoreSettings,
    SkillSquareObjectStore,
    object_ref_from_row,
)
from backend.security import (
    SCANNER_BUNDLE_DIGEST,
    SECURITY_POLICY_VERSION,
    STRUCTURAL_RULES_DIGEST,
    STRUCTURAL_SCANNER,
    STRUCTURAL_SCANNER_VERSION,
    evaluate_structural_security,
)
from backend.security_scanners import (
    SEVERITY_ORDER,
    SCANNER_STAGES,
    ScannerResult,
    run_external_scanners,
)


LOGGER = logging.getLogger("skill-square-security-worker")
LEASE_SECONDS = 300
RULES_PATH = PROJECT_ROOT / "backend" / "security_rules" / "skill-square.yml"


def _resolve_verdict(
    findings: list[dict[str, Any]],
    *,
    missing_required_scanners: bool,
) -> str:
    if any(finding["is_blocking"] for finding in findings):
        return "blocked"
    if missing_required_scanners:
        return "failed"
    if any(
        SEVERITY_ORDER[finding["severity"]] >= SEVERITY_ORDER["medium"]
        for finding in findings
    ):
        return "review_required"
    return "passed"


def _required_scanners() -> set[str]:
    environment = os.getenv("SKILL_SQUARE_ENV", "development").strip().lower()
    configured = {
        item.strip()
        for item in os.getenv("SKILL_SQUARE_SECURITY_REQUIRED_SCANNERS", "").split(",")
        if item.strip()
    }
    if environment == "production":
        return configured | {
            STRUCTURAL_SCANNER,
            "clamav",
            "gitleaks",
            "semgrep",
            "osv-scanner",
            "syft",
        }
    return configured or {STRUCTURAL_SCANNER}


def _enabled_scanners() -> set[str]:
    configured = {
        item.strip()
        for item in os.getenv("SKILL_SQUARE_SECURITY_ENABLED_SCANNERS", "").split(",")
        if item.strip()
    }
    return configured | _required_scanners()


def _object_store() -> SkillSquareObjectStore:
    return SkillSquareObjectStore(
        PROJECT_ROOT,
        ObjectStoreSettings.from_env(credential_profile="security_worker"),
    )


def _claim_job() -> dict[str, Any] | None:
    lease_token = secrets.token_urlsafe(24)
    with connection() as conn:
        with conn.transaction():
            row = conn.execute(
                """
                select
                  j.id as job_id, j.scan_run_id, j.status as job_status,
                  j.attempts, j.max_attempts,
                  r.public_id as scan_run_public_id, r.artifact_sha256,
                  r.status as run_status, r.trigger_type,
                  s.id as submission_id, s.public_id as submission_public_id,
                  s.status as submission_status, s.artifact_sha256 as current_artifact_sha256,
                  s.archive_path, s.archive_storage_provider, s.archive_bucket,
                  s.archive_object_key, s.archive_version_id, s.file_size_bytes,
                  s.latest_security_scan_run_id
                from skill_square.security_scan_jobs j
                join skill_square.security_scan_runs r on r.id = j.scan_run_id
                join skill_square.submissions s on s.id = r.submission_id
                where (
                    (j.status = 'queued' and j.next_attempt_at <= now())
                    or (j.status = 'running' and j.lease_expires_at <= now())
                )
                  and r.status in ('queued', 'running')
                order by j.next_attempt_at, j.id
                for update of j skip locked
                limit 1
                """
            ).fetchone()
            if not row:
                return None
            claimed = conn.execute(
                """
                update skill_square.security_scan_jobs
                set status = 'running', attempts = attempts + 1,
                    lease_token = %s,
                    lease_expires_at = now() + make_interval(secs => %s),
                    last_error = null
                where id = %s
                returning attempts, max_attempts
                """,
                (lease_token, LEASE_SECONDS, row["job_id"]),
            ).fetchone()
            conn.execute(
                """
                update skill_square.security_scan_runs
                set status = 'running', verdict = 'pending',
                    started_at = coalesce(started_at, now()),
                    failure_code = null, failure_message = null
                where id = %s
                """,
                (row["scan_run_id"],),
            )
            conn.execute(
                """
                update skill_square.submissions
                set security_status = 'running', security_verdict = 'pending',
                    security_risk_level = 'unknown'
                where id = %s and latest_security_scan_run_id = %s
                """,
                (row["submission_id"], row["scan_run_id"]),
            )
            return {
                **dict(row),
                "lease_token": lease_token,
                "attempts": claimed["attempts"],
                "max_attempts": claimed["max_attempts"],
            }


def _record_event(
    conn,
    job: dict[str, Any],
    event_type: str,
    comment: str,
    metadata: dict[str, Any],
    *,
    from_status: str | None = None,
    to_status: str | None = None,
) -> None:
    conn.execute(
        """
        insert into skill_square.submission_events (
          submission_id, submission_public_id, actor_id, event_type,
          from_status, to_status, comment, metadata
        ) values (%s, %s, null, %s, %s, %s, %s, %s::jsonb)
        """,
        (
            job["submission_id"],
            job["submission_public_id"],
            event_type,
            from_status or job["submission_status"],
            to_status or job["submission_status"],
            comment,
            json.dumps(metadata, ensure_ascii=False),
        ),
    )


def _mark_stale(job: dict[str, Any]) -> None:
    with connection() as conn:
        with conn.transaction():
            locked = conn.execute(
                """
                select status, lease_token
                from skill_square.security_scan_jobs
                where id = %s for update
                """,
                (job["job_id"],),
            ).fetchone()
            if not locked or locked["status"] != "running" or locked["lease_token"] != job["lease_token"]:
                return
            conn.execute(
                """
                update skill_square.security_scan_jobs
                set status = 'cancelled', lease_token = null, lease_expires_at = null,
                    last_error = 'artifact changed before scan completed'
                where id = %s
                """,
                (job["job_id"],),
            )
            conn.execute(
                """
                update skill_square.security_scan_runs
                set status = 'stale', verdict = 'pending', risk_level = 'unknown',
                    completed_at = now(), failure_code = 'artifact_changed',
                    failure_message = '制品摘要已变化，本次扫描结果失效'
                where id = %s
                """,
                (job["scan_run_id"],),
            )
            conn.execute(
                """
                update skill_square.submissions
                set security_status = 'stale', security_verdict = 'pending',
                    security_risk_level = 'unknown',
                    security_scanned_artifact_sha256 = null
                where id = %s and latest_security_scan_run_id = %s
                """,
                (job["submission_id"], job["scan_run_id"]),
            )


def _complete_job(
    job: dict[str, Any],
    *,
    inspected: dict[str, Any],
    external_results: list[ScannerResult],
    scan_artifacts: list[dict[str, Any]],
    structural_duration_ms: int,
    started_at: datetime,
) -> None:
    evaluation = evaluate_structural_security(inspected)
    completed_at = datetime.now(UTC)
    required = _required_scanners()
    scanner_results = [
        ScannerResult(
            scanner=STRUCTURAL_SCANNER,
            scanner_version=STRUCTURAL_SCANNER_VERSION,
            rules_digest=STRUCTURAL_RULES_DIGEST,
            status=evaluation.scanner_status,
            findings=evaluation.findings,
            summary=evaluation.summary,
            duration_ms=structural_duration_ms,
        ),
        *external_results,
    ]
    completed_scanners = {
        result.scanner
        for result in scanner_results
        if result.status not in {"failed", "skipped"}
    }
    missing_scanners = sorted(required - completed_scanners)
    all_findings = [finding for result in scanner_results for finding in result.findings]
    if all_findings:
        final_risk = max(
            (finding["severity"] for finding in all_findings),
            key=lambda value: SEVERITY_ORDER[value],
        )
    else:
        final_risk = "info"
    final_verdict = _resolve_verdict(
        all_findings,
        missing_required_scanners=bool(missing_scanners),
    )
    run_status = "failed" if missing_scanners else "completed"
    submission_security_status = final_verdict
    failure_code: str | None = None
    failure_message: str | None = None
    stages = dict(evaluation.summary.get("stages") or {})
    for result in external_results:
        stages[SCANNER_STAGES.get(result.scanner, result.scanner)] = result.status
    severity_counts = {
        severity: sum(1 for finding in all_findings if finding["severity"] == severity)
        for severity in ("critical", "high", "medium", "low", "info")
    }
    summary = {
        **evaluation.summary,
        "stages": stages,
        "finding_count": len(all_findings),
        "blocking_finding_count": sum(1 for finding in all_findings if finding["is_blocking"]),
        "severity_counts": severity_counts,
        "required_scanners": sorted(required),
        "completed_scanners": sorted(completed_scanners),
        "attempted_scanners": sorted(result.scanner for result in scanner_results),
        "missing_required_scanners": missing_scanners,
        "scanner_durations_ms": {
            result.scanner: result.duration_ms for result in scanner_results
        },
    }
    if missing_scanners:
        failure_code = "required_scanner_unavailable"
        failure_message = f"必需扫描器尚未完成：{', '.join(missing_scanners)}"

    with connection() as conn:
        with conn.transaction():
            locked = conn.execute(
                """
                select j.status, j.lease_token, r.artifact_sha256,
                       s.artifact_sha256 as current_artifact_sha256
                from skill_square.security_scan_jobs j
                join skill_square.security_scan_runs r on r.id = j.scan_run_id
                join skill_square.submissions s on s.id = r.submission_id
                where j.id = %s
                for update of j, r, s
                """,
                (job["job_id"],),
            ).fetchone()
            if not locked or locked["status"] != "running" or locked["lease_token"] != job["lease_token"]:
                return
            if locked["artifact_sha256"] != locked["current_artifact_sha256"]:
                conn.execute(
                    """
                    update skill_square.security_scan_jobs
                    set status = 'cancelled', lease_token = null, lease_expires_at = null
                    where id = %s
                    """,
                    (job["job_id"],),
                )
                conn.execute(
                    """
                    update skill_square.security_scan_runs
                    set status = 'stale', completed_at = now(),
                        failure_code = 'artifact_changed',
                        failure_message = '制品摘要已变化，本次扫描结果失效'
                    where id = %s
                    """,
                    (job["scan_run_id"],),
                )
                conn.execute(
                    """
                    update skill_square.submissions
                    set security_status = 'stale', security_verdict = 'pending',
                        security_risk_level = 'unknown',
                        security_scanned_artifact_sha256 = null
                    where id = %s and latest_security_scan_run_id = %s
                    """,
                    (job["submission_id"], job["scan_run_id"]),
                )
                return

            for result in scanner_results:
                conn.execute(
                    """
                    insert into skill_square.security_scanner_results (
                      scan_run_id, scanner, scanner_version, rules_digest,
                      status, finding_count, summary, started_at, completed_at
                    ) values (%s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s)
                    on conflict (scan_run_id, scanner) do update
                    set scanner_version = excluded.scanner_version,
                        rules_digest = excluded.rules_digest,
                        status = excluded.status,
                        finding_count = excluded.finding_count,
                        summary = excluded.summary,
                        started_at = excluded.started_at,
                        completed_at = excluded.completed_at
                    """,
                    (
                        job["scan_run_id"],
                        result.scanner,
                        result.scanner_version,
                        result.rules_digest,
                        result.status,
                        len(result.findings),
                        json.dumps(result.summary, ensure_ascii=False),
                        started_at,
                        completed_at,
                    ),
                )
                conn.execute(
                    "delete from skill_square.security_findings where scan_run_id = %s and scanner = %s",
                    (job["scan_run_id"], result.scanner),
                )
            if all_findings:
                with conn.cursor() as cursor:
                    cursor.executemany(
                        """
                        insert into skill_square.security_findings (
                          scan_run_id, scanner, rule_id, severity, category,
                          file_path, line_number, title, evidence_redacted,
                          remediation, is_blocking, fingerprint
                        ) values (
                          %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s
                        )
                        """,
                        [
                            (
                                job["scan_run_id"],
                                finding["scanner"],
                                finding["rule_id"],
                                finding["severity"],
                                finding["category"],
                                finding["file_path"],
                                finding["line_number"],
                                finding["title"],
                                finding["evidence_redacted"],
                                finding["remediation"],
                                finding["is_blocking"],
                                finding["fingerprint"],
                            )
                            for finding in all_findings
                        ],
                    )
            for artifact in scan_artifacts:
                conn.execute(
                    """
                    insert into skill_square.security_scan_artifacts (
                      scan_run_id, scanner, artifact_type, media_type,
                      storage_provider, bucket, object_key, version_id,
                      sha256, size_bytes
                    ) values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    on conflict (scan_run_id, scanner, artifact_type) do update
                    set media_type = excluded.media_type,
                        storage_provider = excluded.storage_provider,
                        bucket = excluded.bucket,
                        object_key = excluded.object_key,
                        version_id = excluded.version_id,
                        sha256 = excluded.sha256,
                        size_bytes = excluded.size_bytes
                    """,
                    (
                        job["scan_run_id"],
                        artifact["scanner"],
                        artifact["artifact_type"],
                        artifact["media_type"],
                        artifact["stored"].provider,
                        artifact["stored"].bucket,
                        artifact["stored"].object_key,
                        artifact["stored"].version_id,
                        artifact["stored"].sha256,
                        artifact["stored"].size_bytes,
                    ),
                )
            conn.execute(
                """
                update skill_square.security_scan_runs
                set status = %s, verdict = %s, risk_level = %s,
                    policy_version = %s, scanner_bundle_digest = %s,
                    summary = %s::jsonb, failure_code = %s, failure_message = %s,
                    completed_at = %s
                where id = %s
                """,
                (
                    run_status,
                    final_verdict,
                    final_risk,
                    SECURITY_POLICY_VERSION,
                    SCANNER_BUNDLE_DIGEST,
                    json.dumps(summary, ensure_ascii=False),
                    failure_code,
                    failure_message,
                    completed_at,
                    job["scan_run_id"],
                ),
            )
            conn.execute(
                """
                update skill_square.security_scan_jobs
                set status = %s, lease_token = null, lease_expires_at = null,
                    last_error = %s
                where id = %s
                """,
                ("failed" if missing_scanners else "completed", failure_message, job["job_id"]),
            )
            conn.execute(
                """
                update skill_square.submissions
                set security_status = %s, security_verdict = %s,
                    security_risk_level = %s, security_policy_version = %s,
                    security_scanned_artifact_sha256 = %s
                where id = %s and latest_security_scan_run_id = %s
                """,
                (
                    submission_security_status,
                    final_verdict,
                    final_risk,
                    SECURITY_POLICY_VERSION,
                    job["artifact_sha256"],
                    job["submission_id"],
                    job["scan_run_id"],
                ),
            )
            if final_verdict == "blocked" and final_risk == "critical":
                revoked = conn.execute(
                    """
                    update skill_square.skill_artifact_versions
                    set revocation_status = 'security_revoked',
                        distribution_status = 'unpublished',
                        revoked_at = coalesce(revoked_at, now())
                    where submission_id = %s
                      and revocation_status = 'active'
                    returning public_id
                    """,
                    (job["submission_id"],),
                ).fetchall()
                if revoked:
                    conn.execute(
                        """
                        update skill_square.submissions
                        set status = 'unpublished', unpublished_at = coalesce(unpublished_at, now())
                        where id = %s and status = 'approved'
                        """,
                        (job["submission_id"],),
                    )
                    _record_event(
                        conn,
                        job,
                        "security_revoked",
                        "Critical 安全发现已自动撤销发布制品",
                        {
                            "scan_run_id": job["scan_run_public_id"],
                            "artifact_versions": [row["public_id"] for row in revoked],
                            "risk_level": "critical",
                        },
                        from_status=job["submission_status"],
                        to_status="unpublished",
                    )
            _record_event(
                conn,
                job,
                "security_scan_failed" if missing_scanners else "security_scan_completed",
                failure_message or f"安全扫描完成：{final_verdict}",
                {
                    "scan_run_id": job["scan_run_public_id"],
                    "artifact_sha256": job["artifact_sha256"],
                    "verdict": final_verdict,
                    "risk_level": final_risk,
                    "policy_version": SECURITY_POLICY_VERSION,
                },
            )


def _complete_invalid_archive(
    job: dict[str, Any],
    *,
    message: str,
    started_at: datetime,
) -> None:
    critical_finding = {
        "scanner": STRUCTURAL_SCANNER,
        "rule_id": "archive.integrity-failed",
        "severity": "critical",
        "category": "archive_integrity",
        "file_path": None,
        "line_number": None,
        "title": "固定制品未通过重复结构校验",
        "evidence_redacted": message[:500],
        "remediation": "重新打包并上传符合平台收录规范的 ZIP。",
        "is_blocking": True,
        "fingerprint": __import__("hashlib").sha256(
            f"{STRUCTURAL_SCANNER}\x00archive.integrity-failed\x00{message}".encode("utf-8")
        ).hexdigest(),
    }
    summary = {
        "policy_version": SECURITY_POLICY_VERSION,
        "scanner_bundle_digest": SCANNER_BUNDLE_DIGEST,
        "stages": {
            "structural": "blocked",
            "malware": "not_run",
            "secrets": "not_run",
            "static_analysis": "not_run",
            "dependencies": "not_run",
        },
        "file_count": 0,
        "finding_count": 1,
        "blocking_finding_count": 1,
        "severity_counts": {
            "critical": 1,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0,
        },
        "runtime_policy": "artifact_blocked",
        "skill_type": "unknown",
        "required_scanners": sorted(_required_scanners()),
        "completed_scanners": [STRUCTURAL_SCANNER],
        "missing_required_scanners": [],
    }

    completed_at = datetime.now(UTC)
    with connection() as conn:
        with conn.transaction():
            locked = conn.execute(
                """
                select status, lease_token
                from skill_square.security_scan_jobs
                where id = %s for update
                """,
                (job["job_id"],),
            ).fetchone()
            if not locked or locked["status"] != "running" or locked["lease_token"] != job["lease_token"]:
                return
            conn.execute(
                """
                insert into skill_square.security_scanner_results (
                  scan_run_id, scanner, scanner_version, rules_digest,
                  status, finding_count, summary, started_at, completed_at
                ) values (%s, %s, %s, %s, 'blocked', 1, %s::jsonb, %s, %s)
                """,
                (
                    job["scan_run_id"],
                    STRUCTURAL_SCANNER,
                    STRUCTURAL_SCANNER_VERSION,
                    STRUCTURAL_RULES_DIGEST,
                    json.dumps(summary, ensure_ascii=False),
                    started_at,
                    completed_at,
                ),
            )
            conn.execute(
                """
                insert into skill_square.security_findings (
                  scan_run_id, scanner, rule_id, severity, category, title,
                  evidence_redacted, remediation, is_blocking, fingerprint
                ) values (%s, %s, %s, 'critical', %s, %s, %s, %s, true, %s)
                """,
                (
                    job["scan_run_id"],
                    STRUCTURAL_SCANNER,
                    critical_finding["rule_id"],
                    critical_finding["category"],
                    critical_finding["title"],
                    critical_finding["evidence_redacted"],
                    critical_finding["remediation"],
                    critical_finding["fingerprint"],
                ),
            )
            conn.execute(
                """
                update skill_square.security_scan_runs
                set status = 'completed', verdict = 'blocked', risk_level = 'critical',
                    summary = %s::jsonb, completed_at = %s
                where id = %s
                """,
                (json.dumps(summary, ensure_ascii=False), completed_at, job["scan_run_id"]),
            )
            conn.execute(
                """
                update skill_square.security_scan_jobs
                set status = 'completed', lease_token = null, lease_expires_at = null
                where id = %s
                """,
                (job["job_id"],),
            )
            conn.execute(
                """
                update skill_square.submissions
                set security_status = 'blocked', security_verdict = 'blocked',
                    security_risk_level = 'critical',
                    security_scanned_artifact_sha256 = %s
                where id = %s and latest_security_scan_run_id = %s
                """,
                (job["artifact_sha256"], job["submission_id"], job["scan_run_id"]),
            )
            revoked = conn.execute(
                """
                update skill_square.skill_artifact_versions
                set revocation_status = 'artifact_compromised',
                    distribution_status = 'unpublished',
                    revoked_at = coalesce(revoked_at, now())
                where submission_id = %s and revocation_status = 'active'
                returning public_id
                """,
                (job["submission_id"],),
            ).fetchall()
            if revoked:
                conn.execute(
                    """
                    update skill_square.submissions
                    set status = 'unpublished', unpublished_at = coalesce(unpublished_at, now())
                    where id = %s and status = 'approved'
                    """,
                    (job["submission_id"],),
                )
                _record_event(
                    conn,
                    job,
                    "security_revoked",
                    "制品完整性校验失败，已自动撤销发布",
                    {
                        "scan_run_id": job["scan_run_public_id"],
                        "artifact_versions": [row["public_id"] for row in revoked],
                        "revocation_status": "artifact_compromised",
                    },
                    from_status=job["submission_status"],
                    to_status="unpublished",
                )
            _record_event(
                conn,
                job,
                "security_scan_completed",
                "安全扫描阻断了无效或受损制品",
                {
                    "scan_run_id": job["scan_run_public_id"],
                    "verdict": "blocked",
                    "risk_level": "critical",
                },
            )


def _fail_or_retry(job: dict[str, Any], exc: Exception) -> None:
    safe_message = str(exc).strip()[:1000] or exc.__class__.__name__
    exhausted = int(job["attempts"]) >= int(job["max_attempts"])
    delay_seconds = min(300, 30 * (2 ** max(0, int(job["attempts"]) - 1)))
    with connection() as conn:
        with conn.transaction():
            locked = conn.execute(
                """
                select status, lease_token
                from skill_square.security_scan_jobs
                where id = %s for update
                """,
                (job["job_id"],),
            ).fetchone()
            if not locked or locked["status"] != "running" or locked["lease_token"] != job["lease_token"]:
                return
            if exhausted:
                conn.execute(
                    """
                    update skill_square.security_scan_jobs
                    set status = 'failed', lease_token = null, lease_expires_at = null,
                        last_error = %s
                    where id = %s
                    """,
                    (safe_message, job["job_id"]),
                )
                conn.execute(
                    """
                    update skill_square.security_scan_runs
                    set status = 'failed', verdict = 'failed', risk_level = 'unknown',
                        failure_code = 'scanner_infrastructure_failure',
                        failure_message = %s, completed_at = now()
                    where id = %s
                    """,
                    (safe_message, job["scan_run_id"]),
                )
                conn.execute(
                    """
                    update skill_square.submissions
                    set security_status = 'failed', security_verdict = 'failed',
                        security_risk_level = 'unknown',
                        security_scanned_artifact_sha256 = null
                    where id = %s and latest_security_scan_run_id = %s
                    """,
                    (job["submission_id"], job["scan_run_id"]),
                )
                _record_event(
                    conn,
                    job,
                    "security_scan_failed",
                    "安全扫描基础设施失败，已按失败关闭处理",
                    {
                        "scan_run_id": job["scan_run_public_id"],
                        "failure_code": "scanner_infrastructure_failure",
                    },
                )
            else:
                conn.execute(
                    """
                    update skill_square.security_scan_jobs
                    set status = 'queued', lease_token = null, lease_expires_at = null,
                        next_attempt_at = now() + make_interval(secs => %s),
                        last_error = %s
                    where id = %s
                    """,
                    (delay_seconds, safe_message, job["job_id"]),
                )
                conn.execute(
                    """
                    update skill_square.security_scan_runs
                    set status = 'queued', verdict = 'pending',
                        failure_code = 'scanner_retry_scheduled',
                        failure_message = %s
                    where id = %s
                    """,
                    (safe_message, job["scan_run_id"]),
                )
                conn.execute(
                    """
                    update skill_square.submissions
                    set security_status = 'queued', security_verdict = 'pending',
                        security_risk_level = 'unknown'
                    where id = %s and latest_security_scan_run_id = %s
                    """,
                    (job["submission_id"], job["scan_run_id"]),
                )


def process_once(store: SkillSquareObjectStore | None = None) -> bool:
    job = _claim_job()
    if not job:
        return False
    if job["current_artifact_sha256"] != job["artifact_sha256"]:
        _mark_stale(job)
        return True
    started_at = datetime.now(UTC)
    try:
        reference = object_ref_from_row(
            job,
            prefix="archive",
            legacy_field="archive_path",
            digest_field="artifact_sha256",
            size_field="file_size_bytes",
        )
        active_store = store or _object_store()
        content = active_store.read_bytes(
            reference,
            expected_sha256=job["artifact_sha256"],
        )
        structural_started = time.monotonic()
        inspected = inspect_zip(content)
        structural_duration_ms = max(
            0,
            round((time.monotonic() - structural_started) * 1000),
        )
        if inspected["artifact_sha256"] != job["artifact_sha256"]:
            raise ObjectStorageError("扫描内容与固定制品摘要不一致")
        enabled = _enabled_scanners() - {STRUCTURAL_SCANNER}
        external_results = run_external_scanners(
            content,
            enabled=enabled,
            required=_required_scanners(),
            rules_path=RULES_PATH,
        )
        scan_artifacts: list[dict[str, Any]] = []
        for result in external_results:
            for artifact in result.artifacts:
                digest = hashlib.sha256(artifact.content).hexdigest()
                stored = active_store.put_security_report(
                    job["scan_run_public_id"],
                    artifact.artifact_type,
                    artifact.content,
                    sha256=digest,
                    media_type=artifact.media_type,
                )
                scan_artifacts.append(
                    {
                        "scanner": result.scanner,
                        "artifact_type": artifact.artifact_type,
                        "media_type": artifact.media_type,
                        "stored": stored,
                    }
                )
        _complete_job(
            job,
            inspected=inspected,
            external_results=external_results,
            scan_artifacts=scan_artifacts,
            structural_duration_ms=structural_duration_ms,
            started_at=started_at,
        )
    except HTTPException as exc:
        _complete_invalid_archive(
            job,
            message=str(exc.detail),
            started_at=started_at,
        )
    except Exception as exc:
        LOGGER.exception("security scan failed for %s", job["scan_run_public_id"])
        _fail_or_retry(job, exc)
    return True


def run(*, once: bool, poll_seconds: float) -> int:
    store = _object_store()
    store.ensure_ready(buckets=(store.settings.submissions_bucket,))
    open_pool()
    try:
        if once:
            return 0 if process_once(store) else 2
        while True:
            if not process_once(store):
                time.sleep(poll_seconds)
    finally:
        close_pool()


def main() -> int:
    parser = argparse.ArgumentParser(description="Skill Square durable security scan worker")
    parser.add_argument("--once", action="store_true", help="process at most one due job")
    parser.add_argument("--poll-seconds", type=float, default=2.0)
    args = parser.parse_args()
    logging.basicConfig(
        level=os.getenv("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    if not 0.2 <= args.poll_seconds <= 60:
        parser.error("--poll-seconds must be between 0.2 and 60")
    return run(once=args.once, poll_seconds=args.poll_seconds)


if __name__ == "__main__":
    raise SystemExit(main())
