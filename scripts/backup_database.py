import subprocess
import sys

from pathlib import Path
from datetime import datetime, timezone
from uuid import uuid4

gpg = sys.argv[1]
directory = Path(sys.argv[2]).resolve()

if directory == Path.cwd() or Path.cwd() in directory.parents:
    raise RuntimeError("Backup directory must be outside the repository")

directory.mkdir(parents=True, exist_ok=True)

stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
target = directory / f"loglens-{stamp}-{uuid4().hex[:8]}.dump.gpg"
partial = target.with_suffix(".gpg.partial")

dump = subprocess.Popen(
    [
        "docker", "compose",
        "--env-file", ".env.staging",
        "-p", "loglens-staging",
        "exec", "-T", "postgres",
        "pg_dump", "-U", "loglens",
        "-d", "loglens", "-Fc"
    ],
    stdout=subprocess.PIPE
)

try:
    result = subprocess.run(
        [
            gpg,
            "--no-symkey-cache",
            "--symmetric",
            "--cipher-algo", "AES256",
            "--compress-algo", "none",
            "--output", partial.as_posix(),
            "-"
        ],
        stdin=dump.stdout
    )

    dump.stdout.close()

    if result.returncode != 0 or dump.wait() != 0:
        raise RuntimeError("Encrypted backup failed")

    partial.rename(target)

    print("PASS | Encrypted backup created")
    print(target)

except BaseException:
    if dump.poll() is None:
        dump.terminate()
        dump.wait()

    partial.unlink(missing_ok=True)
    raise
