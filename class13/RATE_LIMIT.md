# Class 13 — Count the tries (brute force and rate limiting)

Source: [Class 13 lab brief](https://kristenpire.github.io/epita-security-labs/class13/count-the-tries/).

Nine flaws are closed, but the front door is still a password. Eve does not break the door here: she
tries keys, one after another, as fast as the server will answer. The app wrote every failure to its
log and did nothing about it (NotesApp flaw #5).

The local stack runs on **8081** (an independent Compose project, as in Classes 9–11). The two lab
scripts were kept out of the repository; they are the course's own `guess.py`, `spray.py` and
`passwords.txt`.

## Part 1 — two ways to guess

One door, many keys. Against the pre-fix build, the script found the administrator password:

```console
$ python class13/lab/guess.py admin class13/lab/passwords.txt
try   1  123456          -> 200
...
try 146  admin12         -> 200
try 147  admin123        -> 302

147 tries in 11.8 seconds. Answers: {200: 146, 302: 1}
FOUND: admin / admin123
```

The lab's untouched app takes about one second; this fork already stores passwords with Argon2 after
the first login (Class 5), so every wrong check costs time. It still fell in 11.8 seconds. Full
transcript: [evidence/before-guess.txt](evidence/before-guess.txt).

The app saw every try and wrote it down — 146 `login failure username='admin'` lines, all in the
same second — then answered the next one normally:

```console
$ docker compose exec web grep -c "login failure" /var/log/notesapp/app.log
146
```

[evidence/before-log.txt](evidence/before-log.txt).

One key, many doors. `prof.turing`'s password came from the Class 12 backup file, so Eve has one
password and tries it on every account:

```console
$ python class13/lab/spray.py teach123 class13/lab/users.txt
...
35 accounts, one try each, in 1.0 seconds. Answers: {200: 31, 302: 4}
FOUND: 4 accounts open with 'teach123': ['prof.hopper', 'prof.knuth', 'prof.lovelace', 'prof.turing']
```

Each opened account had at most **one** wrong try. A per-account counter would never see this
attack. Full transcript: [evidence/before-spray.txt](evidence/before-spray.txt).

## Part 2 — count the tries, per account

In [web/app.py](../web/app.py), just above `@app.route("/login", ...)`:

```python
MAX_TRIES = 5        # wrong tries allowed for one account
MAX_TRIES_IP = 20    # wrong tries allowed for one address
WINDOW = 60          # in this many seconds
_tries = {}          # key -> the times of the recent wrong tries


def recent_tries(key):
    now = time.time()
    _tries[key] = [t for t in _tries.get(key, []) if now - t < WINDOW]
    return _tries[key]
```

and in `login()`, just under the two form reads:

```python
        user_key = "user:" + username
        ip_key = "ip:" + request.remote_addr
        if (len(recent_tries(user_key)) >= MAX_TRIES
                or len(recent_tries(ip_key)) >= MAX_TRIES_IP):
            log(f"login blocked username={username!r}")
            error = "Too many attempts. Wait one minute."
            return render_template("login.html", error=error), 429
```

Each wrong password is recorded just above the existing failure log:

```python
        recent_tries(user_key).append(time.time())
        recent_tries(ip_key).append(time.time())
        log(f"login failure username={username!r}")
```

The check is **before** the database query and before the password check, so a blocked request does
not even look at the password.

```console
$ python class13/lab/guess.py admin class13/lab/passwords.txt
...
try 196  hacker          -> 429
...
200 tries in 1.7 seconds. Answers: {200: 5, 429: 195}
Not found.
```

Try 147 was the right password, and the server never checked it.
[evidence/after-guess.txt](evidence/after-guess.txt).

The account counter is blind to spraying: each teacher still gets only one try. The address counter
in Part 3 is what sees that.

## Part 3 — count the tries, per address

`MAX_TRIES_IP = 20` and the second `recent_tries(ip_key)` check (both already in the block above).
Twenty wrong tries from one address are allowed because a whole classroom can share one address;
five is the limit for one account.

```console
$ python class13/lab/spray.py teach123 class13/lab/users.txt
...
35 accounts, one try each, in 0.6 seconds. Answers: {200: 20, 429: 15}
FOUND: 0 accounts open with 'teach123': []
```

Tries 1–20 answered `200`; from try 21 the door said `429`. The four teachers sit at positions
22–25 in the sorted list, so Eve never reached them. [evidence/after-spray.txt](evidence/after-spray.txt).

The web process restarted between the two measurements so the in-memory counters started empty — exactly what the lab's rebuild does between its parts.

## Part 4 — prove it, and see the price

```console
$ docker compose restart web

$ curl -s -o /dev/null -w "%{http_code}\n" -d "username=alice&password=alicepw" http://localhost:8081/login
302

$ python class13/lab/guess.py alice class13/lab/passwords.txt
200 tries in 1.4 seconds. Answers: {200: 5, 429: 195}
Not found.

$ curl ... alice / alicepw        # the right password, from the real alice
429
$ curl ... bob / bobpw            # another account
302

$ docker compose exec web grep "login blocked" /var/log/notesapp/app.log | tail -n 3
2026-12-02 15:25:29 login blocked username='alice'
2026-12-02 15:25:29 login blocked username='alice'
2026-12-02 15:25:29 login blocked username='alice'

# after one minute, the right alice password again
302
```

After one minute the old tries fall out of the window and the same correct password opens the door.
[evidence/after-proof.txt](evidence/after-proof.txt).

As the lab asks: **the price** is that Eve, from her own address, can spend alice's five tries on
purpose and keep the real alice out for a minute. The lock knows the account name, not who is
typing, so it can be used against the account it protects. That is why the wait is one minute and
not forever. Bob, whose account Eve did not touch, logs in normally throughout.

The rest of the app is unaffected: 12/12 Class 12 checks still pass and the 52-test suite is green
after the change ([evidence/regression.txt](evidence/regression.txt)).

## Hand-in

```text
RATE LIMIT — NotesApp flaw #5 closed
  Attack 1:  admin password found after 147 tries, in 11.8 seconds
  Attack 2:  4 accounts opened with the one password "teach123"
  Fix 1:     counter per account   -> guess.py answers: 200 x 5 , 429 x 195
  Fix 2:     counter per address   -> spray.py: FOUND 0 accounts
  Proof:     real alice login                 -> 302
             alice, right password, blocked   -> 429
  The price: Eve can burn alice's five tries and lock the real alice out for a minute, as often as
             she likes; the wait makes guessing slow and visible, it does not make the password strong.
```

`users.txt` was produced from the seed database (35 accounts). The three lab files and `users.txt`
are not part of the submission. Only the repaired [web/app.py](../web/app.py) is committed.

## Predictions

Recorded before running the checkpoints:

| question | predicted | why |
|---|---|---|
| 200 wrong passwords on `admin`, as fast as the script can | **C — it answers every one** | there is no counter, no delay and no lockout anywhere in `login()` |
| 35 accounts, one password `teach123` | **4 teachers open** | one shared human password, one try per account, so a per-account counter would see almost nothing |
| After the per-account counter, the same 200 tries | **5 then 429, password not found** | the sixth request is refused before the password check |
| After the per-address counter, the spray | **20 then 429, 0 open** | the teachers are at positions 22–25, beyond the twentieth try |
| The right alice password right after Eve's attack | **429** | the counter cannot tell Eve from alice; that is the price |
| The right alice password one minute later | **302** | tries older than `WINDOW` are forgotten |

All six matched.

## Notes

- The counter lives in the process memory. A restart clears it, and with several web workers each
  worker would count separately. A real deployment keeps the count in Redis or the database, and
  behind a proxy it must read the client address from a trusted `X-Forwarded-For`, not from
  `request.remote_addr`, which would be the proxy for everyone.
- The dictionary is unbounded: one entry per username ever tried. The lab's optional tips (key by
  username plus address, Flask-Limiter, growing waits) are the next steps; the simple counter is
  what the hour asks for. [Flask-Limiter](https://flask-limiter.readthedocs.io/) would do the
  per-address half in one decorator.
- A 429 is the RFC 6585 status for *Too Many Requests*; it is the code the lab's scripts already
  understand. The block is logged as `login blocked`, not as a failure, so the log shows both what
  was tried and what the server refused to check.
- Argon2 already made each check expensive. It did not stop the attack — 147 tries still took only
  11.8 seconds. A counter makes guessing *slow and visible*; a strong password and a second factor
  (Class 6) are what make it *fail*.

