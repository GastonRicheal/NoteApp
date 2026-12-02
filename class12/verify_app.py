"""Class 12 acceptance check: the hardened app still does its three jobs.

Runs over plain HTTP against a locally running NotesApp and prints one line per
check. It uses only the public course accounts. No secret is read or printed.

    python class12/verify_app.py --base http://localhost:8081
"""

import argparse
import http.client
import re
import sys
import urllib.parse


def request(base, method, path, form=None, cookie=None):
    parsed = urllib.parse.urlparse(base)
    connection = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=15)
    body = None
    headers = {}
    if form is not None:
        body = urllib.parse.urlencode(form)
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    if cookie:
        headers["Cookie"] = cookie
    try:
        connection.request(method, path, body, headers)
        response = connection.getresponse()
        text = response.read().decode("utf-8", "replace")
        set_cookie = response.getheader("Set-Cookie")
        return response.status, text, (set_cookie or "").split(";")[0]
    finally:
        connection.close()


def login(base, username, password):
    status, _, cookie = request(base, "POST", "/login",
                                {"username": username, "password": password})
    return status, cookie


def csrf(base, path, cookie):
    status, text, refreshed = request(base, "GET", path, cookie=cookie)
    match = re.search(r'name="csrf_token" value="([^"]+)"', text)
    return status, (match.group(1) if match else None), (refreshed or cookie)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", default="http://localhost:8081")
    args = parser.parse_args()
    checks = []

    status, _, _ = request(args.base, "GET", "/healthz")
    checks.append(("health endpoint", 200, status, "ok"))

    status, alice = login(args.base, "alice", "alicepw")
    checks.append(("alice login", 302, status, ""))
    status, dashboard, _ = request(args.base, "GET", "/dashboard", cookie=alice)
    checks.append(("alice sees her grades", 200, status,
                   "My grades" if "My grades" in dashboard else "missing heading"))
    checks.append(("alice sees a note row", 200, status,
                   "note id 1" if re.search(r"<td>1</td>", dashboard) else "missing row"))

    status, teacher = login(args.base, "prof.turing", "teach123")
    checks.append(("teacher login", 302, status, ""))
    status, token, teacher = csrf(args.base, "/teacher", teacher)
    checks.append(("teacher form carries a CSRF token", 200, status,
                   "token present" if token else "missing token"))
    if token:
        status, _, _ = request(args.base, "POST", "/grades", {
            "csrf_token": token, "note_id": "1", "grade": "16.2",
            "comment": "Class 12 verification save",
        }, cookie=teacher)
        checks.append(("teacher saves a grade", 302, status, ""))

    status, dashboard, _ = request(args.base, "GET", "/dashboard", cookie=alice)
    checks.append(("alice reads the saved grade", 200, status,
                   "16.2" if "16.2" in dashboard else "grade missing"))
    checks.append(("alice reads the saved comment", 200, status,
                   "comment present" if "Class 12 verification save" in dashboard
                   else "comment missing"))

    status, admin = login(args.base, "admin", "admin123")
    checks.append(("admin login", 302, status, ""))
    status, token, admin = csrf(args.base, "/admin", admin)
    checks.append(("admin form carries a CSRF token", 200, status,
                   "token present" if token else "missing token"))
    if token:
        status, text, _ = request(args.base, "POST", "/admin/ping",
                                  {"csrf_token": token, "host": "127.0.0.1"},
                                  cookie=admin)
        checks.append(("admin pings 127.0.0.1", 200, status,
                       "PING output" if "PING" in text else "no ping output"))

    failed = 0
    for label, expected, actual, detail in checks:
        ok = expected == actual
        failed += not ok
        suffix = f" ({detail})" if detail else ""
        print(f"{'PASS' if ok else 'FAIL'}  {label}: HTTP {actual}, expected {expected}{suffix}")
    print(f"\n{len(checks) - failed}/{len(checks)} checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
