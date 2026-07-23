from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from dotenv import load_dotenv


PROJECT_ROOT = Path(__file__).resolve().parents[1]
load_dotenv(PROJECT_ROOT / ".env")


def update_osv_cache() -> None:
    cache_home = Path(os.getenv("SKILL_SQUARE_OSV_CACHE_HOME", "").strip())
    if not str(cache_home) or str(cache_home) == ".":
        raise RuntimeError("SKILL_SQUARE_OSV_CACHE_HOME 未配置")
    cache_home.mkdir(mode=0o700, parents=True, exist_ok=True)
    binary = shutil.which(os.getenv("SKILL_SQUARE_OSV_SCANNER_BINARY", "osv-scanner"))
    if not binary:
        raise RuntimeError("osv-scanner 不可用")

    with tempfile.TemporaryDirectory(prefix="skill-square-osv-update-") as temp:
        fixtures = Path(temp)
        (fixtures / "requirements.txt").write_text("requests==2.19.0\n", encoding="utf-8")
        (fixtures / "package-lock.json").write_text(
            json.dumps(
                {
                    "name": "skill-square-osv-cache-update",
                    "version": "1.0.0",
                    "lockfileVersion": 3,
                    "packages": {
                        "": {"name": "skill-square-osv-cache-update", "version": "1.0.0"},
                        "node_modules/lodash": {"version": "4.17.20"},
                    },
                },
                separators=(",", ":"),
            ),
            encoding="utf-8",
        )
        environment = {
            "PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin",
            "HOME": str(cache_home),
            "XDG_CACHE_HOME": str(cache_home / ".cache"),
            "TMPDIR": temp,
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "NO_COLOR": "1",
        }
        for name in ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy"):
            if os.getenv(name):
                environment[name] = str(os.environ[name])
        certificate = Path("/opt/homebrew/etc/ca-certificates/cert.pem")
        if certificate.is_file():
            environment["SSL_CERT_FILE"] = str(certificate)
        completed = subprocess.run(
            [
                binary,
                "scan",
                "source",
                "--offline-vulnerabilities",
                "--download-offline-databases",
                "--no-resolve",
                "--allow-no-lockfiles",
                str(fixtures),
            ],
            env=environment,
            cwd=fixtures,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            timeout=900,
            shell=False,
            check=False,
        )
        if completed.returncode not in {0, 1}:
            raise RuntimeError((completed.stderr or "OSV database update failed")[:1000])
    cached = list(cache_home.rglob("*.zip"))
    if not cached:
        raise RuntimeError("OSV 离线数据库更新后未找到缓存文件")
    print(f"OSV offline databases ready: {len(cached)} archives")


def main() -> int:
    parser = argparse.ArgumentParser(description="Update Skill Square scanner databases")
    parser.add_argument("--osv", action="store_true", help="update OSV offline databases")
    args = parser.parse_args()
    if not args.osv:
        parser.error("至少选择一个数据库：--osv")
    if args.osv:
        update_osv_cache()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
