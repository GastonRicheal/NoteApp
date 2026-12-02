"""Create the private runtime secrets that Docker Compose reads from .env.

The file is never committed. Values are generated once and never printed, so a
terminal transcript or screenshot cannot leak them. If .env already exists it is
retained unchanged; a missing key is reported instead of silently replaced.
"""

import base64
import os
from pathlib import Path
import re
import secrets
import subprocess


ROOT = Path(__file__).resolve().parent.parent
ENV_PATH = ROOT / ".env"
REQUIRED = ("POSTGRES_PASSWORD", "JWT_SECRET", "SECRET_KEY")


def make_private(path: Path, directory: bool = False):
    """Restrict a local secret file to the current account, SYSTEM and admins."""
    if os.name == "nt":
        # Windows chmod cannot remove inherited NTFS permissions. Use the SID
        # so localized account names and non-ASCII paths do not matter.
        identity = subprocess.run(["whoami", "/user", "/fo", "csv", "/nh"],
                                  check=True, capture_output=True).stdout
        match = re.search(rb"S-1-5-[0-9-]+", identity)
        if not match:
            raise RuntimeError("Could not determine the current Windows SID.")
        account = "*" + match.group().decode("ascii")
        grant = "(OI)(CI)F" if directory else "F"
        result = subprocess.run(
            ["icacls", str(path), "/inheritance:r", "/grant:r",
             f"{account}:{grant}", f"*S-1-5-18:{grant}", f"*S-1-5-32-544:{grant}"],
            capture_output=True,
        )
        if result.returncode:
            raise RuntimeError("Could not restrict the local .env access control list.")
    else:
        path.chmod(0o700 if directory else 0o600)


def new_values():
    """Three independent random values: DB role, JWT signing key and Flask session key."""
    uid = os.getuid() if hasattr(os, "getuid") else 10001
    gid = os.getgid() if hasattr(os, "getgid") else 10001
    if not uid or not gid:
        raise RuntimeError("Run provision_env.py as a regular user, not root.")
    return {
        "POSTGRES_PASSWORD": secrets.token_urlsafe(36),
        # The application requires 32 raw bytes encoded as Base64.
        "JWT_SECRET": base64.b64encode(secrets.token_bytes(32)).decode("ascii"),
        "SECRET_KEY": secrets.token_urlsafe(36),
        # The container user must own the same UID/GID as the mounted .secrets
        # files on Linux; Windows Docker Desktop accepts the default pair.
        "NOTESAPP_UID": str(uid),
        "NOTESAPP_GID": str(gid),
    }


def main():
    if ENV_PATH.exists():
        contents = ENV_PATH.read_text(encoding="utf-8-sig")
        missing = [name for name in REQUIRED if not contents_has_value(contents, name)]
        if missing:
            raise RuntimeError(
                "Existing .env has no value for: " + ", ".join(missing)
                + ". Fix it privately; it was not overwritten."
            )
        make_private(ENV_PATH)
        print("Existing .env retained; no secret was replaced.")
        for name in ("NOTESAPP_UID", "NOTESAPP_GID"):
            if not contents_has_value(contents, name):
                print(f"Warning: .env has no {name}; Linux builds default to 10001 and may "
                      "not be able to read .secrets/.")
        return

    values = new_values()
    descriptor = os.open(ENV_PATH, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
        for name, value in values.items():
            handle.write(f"{name}={value}\n")
    make_private(ENV_PATH)
    print("Created .env with three new random secrets (values not displayed).")
    print("Next: python scripts/generate_comment_key.py")
    print("      python scripts/generate_export_hmac_key.py")
    print("Then rotate an existing database role (class12/SECRETS_LEAST_PRIVILEGE.md) "
          "before rebuilding.")


def contents_has_value(contents: str, name: str) -> bool:
    pattern = re.compile(rf"^{re.escape(name)}=(.+)$", re.MULTILINE)
    match = pattern.search(contents)
    return bool(match and match.group(1).strip())


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        raise SystemExit(f"Runtime provisioning failed: {error}") from None
