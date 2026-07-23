from __future__ import annotations

import argparse
import logging
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

from dotenv import load_dotenv


PROJECT_ROOT = Path(__file__).resolve().parents[1]
load_dotenv(PROJECT_ROOT / ".env")

from backend.db import close_pool, connection, open_pool
from backend.security import SECURITY_POLICY_VERSION, queue_security_scan


LOGGER = logging.getLogger("skill-square-security-rescan")


def enqueue_due_rescans(*, older_than_days: int, limit: int) -> int:
    cutoff = datetime.now(UTC) - timedelta(days=older_than_days)
    queued = 0
    with connection() as conn:
        with conn.transaction():
            rows = conn.execute(
                """
                select s.*
                from skill_square.submissions s
                left join skill_square.security_scan_runs r
                  on r.id = s.latest_security_scan_run_id
                where s.artifact_sha256 ~ '^[0-9a-f]{64}$'
                  and s.status in ('pending_review', 'approved', 'unpublished')
                  and (
                    r.id is null
                    or r.completed_at is null
                    or r.completed_at < %s
                    or r.policy_version <> %s
                  )
                  and not exists (
                    select 1 from skill_square.security_scan_runs active
                    where active.submission_id = s.id
                      and active.artifact_sha256 = s.artifact_sha256
                      and active.status in ('queued', 'running')
                  )
                order by coalesce(r.completed_at, '-infinity'::timestamptz), s.id
                for update of s skip locked
                limit %s
                """,
                (cutoff, SECURITY_POLICY_VERSION, limit),
            ).fetchall()
            for row in rows:
                queue_security_scan(
                    conn,
                    dict(row),
                    trigger_type="scheduled_rescan",
                    requested_by_id=None,
                )
                queued += 1
    return queued


def main() -> int:
    parser = argparse.ArgumentParser(description="Queue scheduled Skill security rescans")
    parser.add_argument("--older-than-days", type=int, default=7)
    parser.add_argument("--limit", type=int, default=100)
    args = parser.parse_args()
    if not 1 <= args.older_than_days <= 365:
        parser.error("--older-than-days must be between 1 and 365")
    if not 1 <= args.limit <= 1000:
        parser.error("--limit must be between 1 and 1000")
    logging.basicConfig(
        level=os.getenv("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    open_pool()
    try:
        count = enqueue_due_rescans(
            older_than_days=args.older_than_days,
            limit=args.limit,
        )
        LOGGER.info("queued %s scheduled security rescans", count)
    finally:
        close_pool()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
