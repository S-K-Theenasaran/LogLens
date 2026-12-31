import subprocess
import sys

from pathlib import Path
from uuid import uuid4
from getpass import getpass

gpg = sys.argv[1]
backup = Path(sys.argv[2]).resolve()

if not backup.is_file():
    raise RuntimeError("Backup not found")

if backup.stat().st_size > 64 * 1024 * 1024:
    raise RuntimeError("Backup too large for this memory-based test")

password = getpass("Enter backup passphrase: ")

try:
    result = subprocess.run(
        [
            gpg,
            "--batch",
            "--pinentry-mode", "loopback",
            "--passphrase-fd", "0",
            "--no-symkey-cache",
            "--output", "-",
            "--decrypt", str(backup)
        ],
        input=(password + "\n").encode("utf-8"),
        stdout=subprocess.PIPE
    )
finally:
    del password

if result.returncode != 0:
    raise SystemExit("FAIL | Backup decryption failed")

archive = result.stdout

if not archive.startswith(b"PGDMP"):
    raise RuntimeError("Invalid PostgreSQL archive")

print("PASS | Backup decrypted and archive validated")

db = "loglens_restore_test_" + uuid4().hex[:12]

compose = [
    "docker", "compose",
    "--env-file", ".env.staging",
    "-p", "loglens-staging",
    "exec", "-T", "postgres"
]

created = False

try:
    subprocess.run(
        compose + ["createdb", "-U", "loglens", "-T", "template0", db],
        check=True
    )

    created = True

    subprocess.run(
        compose + [
            "psql", "-U", "loglens", "-d", "postgres",
            "-v", "ON_ERROR_STOP=1",
            "-c", f"REVOKE CONNECT ON DATABASE {db} FROM PUBLIC;"
        ],
        check=True
    )

    subprocess.run(
        compose + [
            "pg_restore", "--single-transaction",
            "--no-owner", "--no-privileges",
            "-U", "loglens", "-d", db
        ],
        input=archive,
        check=True
    )

    subprocess.run(
        compose + [
            "psql", "-U", "loglens", "-d", db,
            "-c", "SELECT COUNT(*) AS restored_logs FROM logs;"
        ],
        check=True
    )

    print("PASS | Encrypted backup recovery verified")

finally:
    if created:
        subprocess.run(
            compose + ["dropdb", "-U", "loglens", db],
            check=True
        )
