"""Apply the private Compose password to an existing PostgreSQL role, preserving data.

Class 12: changing POSTGRES_PASSWORD in .env does not change a role in an
already-initialized pgdata volume. This helper sends the password to psql's
\\password over stdin, so it never appears in argv, a SQL file or the output.
Run it after `docker compose up -d db` and before recreating web.
"""

import json
from pathlib import Path
import secrets
import subprocess


ROOT = Path(__file__).resolve().parent.parent


def compose(*arguments, input=None):
    # Bytes preserve LF on Windows; text-mode stdin can add a CR to a password.
    result = subprocess.run(["docker", "compose", *arguments], cwd=ROOT,
                            input=input.encode("utf-8") if input is not None else None,
                            capture_output=True, timeout=60)
    result.stdout = result.stdout.decode("utf-8", errors="replace")
    result.stderr = result.stderr.decode("utf-8", errors="replace")
    return result


def connect(candidate):
    """Authenticate over the Compose network, where PostgreSQL enforces SCRAM."""
    return compose(
        "exec", "-T", "db", "sh", "-c",
        'IFS= read -r PGPASSWORD; export PGPASSWORD PGCONNECT_TIMEOUT=5; '
        'exec psql -h db -U notesapp -d notesapp -v ON_ERROR_STOP=1 -Atc "SELECT 1"',
        input=candidate + "\n",
    )


def main():
    config = compose("config", "--format", "json")
    if config.returncode:
        raise RuntimeError("Cannot load Compose; run python scripts/provision_env.py first.")
    environment = json.loads(config.stdout)["services"]["db"]["environment"]
    password = environment["POSTGRES_PASSWORD"]
    if not password or any(character in password for character in "\r\n"):
        raise RuntimeError("The database password must be a non-empty single line.")
    if (environment.get("POSTGRES_USER") != "notesapp"
            or environment.get("POSTGRES_DB") != "notesapp"):
        raise RuntimeError("This helper is limited to the notesapp course database.")

    # Prove first that the network path really checks the password.
    wrong = connect(secrets.token_urlsafe(36))
    if wrong.returncode == 0 or "password authentication failed" not in wrong.stderr:
        raise RuntimeError("Network password authentication is not enforced, or db is not running.")
    already = connect(password)
    if already.returncode == 0 and already.stdout.strip() == "1":
        print("The configured password already authenticates over TCP; nothing to change.")
        return
    if "password authentication failed" not in already.stderr:
        raise RuntimeError("Database is not ready; run docker compose up -d db first.")

    # The course database permits its administrative connection over the local
    # Unix socket. \\password hashes locally before sending ALTER ROLE.
    changed = compose("exec", "-T", "db", "psql", "-U", "notesapp", "-d", "notesapp",
                      "-v", "ON_ERROR_STOP=1", "-c", "\\password notesapp",
                      input=password + "\n" + password + "\n")
    if changed.returncode:
        raise RuntimeError("PostgreSQL password change failed; no data volume was removed.")

    after = connect(password)
    if after.returncode or after.stdout.strip() != "1":
        raise RuntimeError("The configured password could not be verified after rotation.")
    print("Database role password rotated and verified over TCP. Existing data retained.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, KeyError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        raise SystemExit(f"Database rotation failed: {error}") from None
