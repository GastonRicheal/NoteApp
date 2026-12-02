# Class 12 — Change the locks, take back the keys

Source: [Class 12 lab brief](https://kristenpire.github.io/epita-security-labs/class12/secrets-permissions-docker/).

Six classes closed doors so Eve could not get in. This lab asks the other question: if one bug gets
through, how much does Eve get? The answer was **everything** — a database password from a file
that no longer exists, a container running as `root` with two world-writable password files, the
host Docker socket, and the whole project tree at `/host` (NotesApp flaws #12, #6 and #13).

## Part 1 — find what Git remembers

The file is gone from the current tree but not from history:

```console
$ git log --oneline -- web/config.py
aac1eb6 Move config to environment variables
9f1e9fe Add hard-coded config for database and JWT

$ git show 9f1e9fe:web/config.py
POSTGRES_PASSWORD = "notesapp_pg_pw_2024"
JWT_SECRET = "s3cr3t"
SECRET_KEY = "dev-session-key"
```

Deleting the file added a page; it did not remove the old one. The current tree still had the
database password in **seven** places across **five** files — `docker-compose.yml` twice,
`web/Dockerfile`, `web/app.py`, `scripts/verify_comments.py`, and the deliberately isolated Class 6
pre-fix replay fixture twice. The lab's untouched app has four lines in three files; this fork has
extra coursework tooling.

The database role still used that value when this lab started; the rotation below is what replaced
it. The whole history/search transcript is [evidence/before-git.txt](evidence/before-git.txt).

## Part 2 — change the locks

Three new random values were generated into `.env`, which Git ignores:

```console
$ python scripts/provision_env.py
Created .env with three new random secrets (values not displayed).

$ git check-ignore -v .env
.gitignore:7:.env	.env
```

`provision_env.py` never prints a value, never overwrites an existing `.env`, and restricts the file
to the current account, SYSTEM and administrators (NTFS ACL on Windows, `0600` on Linux). The
committed [.env.example](../.env.example) contains the names only.

`docker-compose.yml` now reads names, not values:

```yaml
POSTGRES_PASSWORD: "${POSTGRES_PASSWORD:?Run python scripts/provision_env.py first}"
JWT_SECRET: "${JWT_SECRET:?Run python scripts/provision_env.py first}"
SECRET_KEY: "${SECRET_KEY:?Run python scripts/provision_env.py first}"
```

`web/app.py` has no fallback and no default:

```python
DB_PASSWORD = os.environ["POSTGRES_PASSWORD"]
JWT_KEY = load_jwt_key()          # os.environ["JWT_SECRET"], 32 bytes in Base64
app.secret_key = os.environ["SECRET_KEY"]
```

The class 3 comment key and class 4 export HMAC key stay in their read-only Compose secret files:
they were never in Git, and changing them would make existing comments unreadable and old exports
invalid — the lab's own warning. The JWT key, which the lab treats as one of the three secrets, is
now provisioned through `.env`, so it was rotated and every old session was logged out.

An existing `pgdata` volume keeps the old role password, so it was changed on the running database
before rebuilding. The helper sends the value over stdin, never argv:

```console
$ docker compose up -d db
$ python scripts/rotate_db_password.py
Database role password rotated and verified over TCP. Existing data retained.
```

Proving the old key from Git history is dead:

```console
$ docker compose exec web python -c "psycopg2.connect(host='db', ..., password='notesapp_pg_pw_2024')"
psycopg2.OperationalError: ... FATAL:  password authentication failed for user "notesapp"
```

The new password opens the same database and the app is healthy again:
[evidence/after-runtime.txt](evidence/after-runtime.txt).

## Part 3 — take back the keys

Who was the app, and what could it reach?

```console
$ docker compose exec web id
uid=0(root) gid=0(root) groups=0(root)

$ docker compose exec web ls -l /app/config.env /app/backups/
-rw-rw-rw- 1 root root 32 ... /app/config.env
-rwxrwxrwx 1 root root 81 ... /app/backups/users_backup.sql

$ docker compose exec web cat /app/config.env /app/backups/users_backup.sql
DB_PASSWORD=notesapp_pg_pw_2024
admin:admin123:admin
prof.turing:teach123:teacher

$ docker compose exec web ls -l /var/run/docker.sock
srw-rw---- 1 root root 0 ... /var/run/docker.sock
$ docker compose exec web ls /host
CLASS04_HMAC_EXPORT.md  HOMEWORK_SESSION03.md  README.md  class05  ...
```

Every user in the container could read and change both password files, and the container held a
line to the Docker engine and the whole checkout. The full capture is
[evidence/before-runtime.txt](evidence/before-runtime.txt) and the pre-fix Compose mounts are in
[evidence/before-compose-config.yml](evidence/before-compose-config.yml).

The fix is in [web/Dockerfile](../web/Dockerfile) and
[docker-compose.yml](../docker-compose.yml):

- a dedicated `notesapp` user (UID/GID from `.env`, so it can read the two mounted key files on
  Linux), everything after `USER notesapp`; `/app` is not writable;
- one writable directory, `/var/log/notesapp`, mode `0750`, its log `0640`;
- `config.env` and the plaintext `users_backup.sql` are **not created at all**;
- no `volumes:` on `web`: no `/var/run/docker.sock`, no `.:/host`.

## Part 4 — prove it

```console
$ docker compose exec web id
uid=10001(notesapp) gid=10001(notesapp) groups=10001(notesapp)

$ docker compose exec web ls -l /app/config.env /app/backups /var/run/docker.sock /host
ls: cannot access '/app/config.env': No such file or directory
ls: cannot access '/app/backups': No such file or directory
ls: cannot access '/var/run/docker.sock': No such file or directory
ls: cannot access '/host': No such file or directory

$ docker compose exec web touch /app/newfile
touch: cannot touch '/app/newfile': Permission denied
```

And the app still does its three jobs — 12/12 checks in
[evidence/app-still-works.txt](evidence/app-still-works.txt):

```console
$ python class12/verify_app.py --base http://localhost:8081
PASS  health endpoint: HTTP 200 ...
PASS  alice login: HTTP 302 ...
PASS  teacher saves a grade: HTTP 302 ...
PASS  admin pings 127.0.0.1: HTTP 200 (PING output)
12/12 checks passed
```

The full existing suite still passes in the non-root container:

```console
$ docker compose exec -T -e NOTESAPP_TEST_DB=1 web python -m unittest discover -s tests -v
Ran 52 tests in 4.831s
OK
```

[evidence/regression.txt](evidence/regression.txt) has the complete output. The database volume was
kept: 35 users, 4 classes, 60 enrollments, 60 notes and 60 encrypted comments before and after the
rotation. A private dump was written to the Git-ignored `.secrets/pre-class12-backup.sql`; it is not
part of the submission.

The live configuration now contains none of the three historical values. The only remaining
occurrence in the tree is the Class 6 **pre-fix replay fixture** (`class06/replay/docker-compose.prefix.yml`),
which must keep the old classroom password to build the vulnerable revision it demonstrates. It is
an isolated test stack, never the live app — see [evidence/after-git.txt](evidence/after-git.txt).

## Hand-in

```text
SECRETS + LEAST PRIVILEGE — NotesApp flaws #12, #6, #13 closed

  Find:   git show 9f1e9fe:web/config.py  -> DB password: notesapp_pg_pw_2024  (deleted on 9 Sept)
          git grep (today)                -> 7 lines in 5 files   (lab's untouched app: 4 in 3)
          docker compose exec web id      -> uid=0(root) gid=0(root) groups=0(root)
          /app/config.env                 -> -rw-rw-rw-  (and backups/users_backup.sql -rwxrwxrwx)

  Fix:    3 new secrets in .env (not in Git), ${...} in docker-compose.yml, no default in app.py
          ALTER USER on the database
          Dockerfile: USER notesapp, log 0640, no config.env, no backup
          docker-compose.yml: no docker.sock, no /host

  Closed: old DB password                 -> password authentication failed
          id                              -> uid=10001(notesapp) gid=10001(notesapp)
          config.env, backups, docker.sock, /host -> No such file or directory, 4 times

  Still works: alice sees grades [x]  teacher saves a grade [x]  admin ping [x]
```

## Predictions

Recorded before running the checkpoints:

| question | predicted | why |
|---|---|---|
| Can you still read the deleted `web/config.py`? | **yes, all three secrets** | Git only adds pages; deleting a file adds a "deleted" page, it does not unbind the old one |
| Who is the app inside the container? | **root** | the Dockerfile has no `USER`, and the planted flaw says so |
| After the fix, what does `id` say? | **uid=10001(notesapp)** | `USER notesapp` is baked into the image; `--build` is required |
| Are `config.env`, `backups`, `docker.sock`, `/host` reachable? | **no, four times** | they are no longer created or mounted |
| Does a real login still work? | **yes, 302** | nothing about the credentials or the app's jobs changed |

All five matched.

## Notes

- The lab's three secrets are all in `.env`: database password, JWT signing key and Flask session
  key. The `.env` file is Git-ignored and its ACL is restricted; the committed example has names
  only. In a real deployment these belong in a secret manager, not in an environment file.
- The published database port `5432` is the lab's **optional** extra door. It was left open because
  a host-side Session 3 helper (`scripts/verify_comments.py`) connects through it. The required
  container escapes — root, open files, Docker socket, `/host` — are closed.
- On Linux the container UID/GID must match the owner of `.secrets/` or Docker's bind mount hides
  the two key files from the non-root user. `provision_env.py` records the current user's IDs in
  `.env`, and the image builds the same user. On Windows the Docker Desktop mounts ignore the
  numbers, so the default pair works.
- Rotating the class 3 comment key would have made the 60 stored comments unreadable; rotating the
  class 4 HMAC key would have invalidated exports signed before this class. Both were left in their
  read-only secret files and only the leaked database password plus the class 7 JWT key were
  rotated. This is the lab's own distinction between a key that leaked and a key that did not.

