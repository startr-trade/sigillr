#!/usr/bin/env python3
"""Usage: python3 run.py <folder of vectors>   (e.g. conformance/lookup/v1)

A second, independent verifier over the Sigillr lookup conformance vectors: the rules R1 to R9 of
the guide page "Write a verifier in any language", in the Python standard library only. It plays
every vector, makes no network calls, and exits non-zero naming each failing vector.
"""
import json
import os
import re
import sys
from datetime import datetime, timedelta

MAX_QUERY, MAX_BODY, MAX_RETRY_AFTER, DEFAULT_CAP = 200, 1024 * 1024, 2, 60
COMMIT = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
KNOWN = {"active", "not_yet_valid", "expired", "revoked", "unknown", "suspended", "lapsed", "provisional"}
KEY_TYPES = {"x509", "ssh", "openpgp"}


class Failed(Exception):
    """A lookup error: kind as the vectors name it, and the problem's code if any."""

    def __init__(self, kind, code=None):
        super().__init__(kind)
        self.kind, self.code = kind, code

def when(s):  # an RFC 3339 time
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def pre_check(op, raw):
    """R8: refuse a malformed query before any request."""
    q = raw.strip()
    code = "invalid_fingerprint" if op == "key" else "invalid_user_id"
    if (not q or len(q.encode()) > MAX_QUERY
            or any(not 0x20 <= ord(c) <= 0x7E for c in q)
            or any(c in q for c in "/?#%")):
        raise Failed("invalid_query", code)
    return q


def cache_key(op, q):
    """R3: case-insensitive, except an OpenSSH SHA256: fingerprint."""
    return (op, q if op == "key" and q.startswith("SHA256:") else q.lower())


def as_problem(body):
    """A problem body (RFC 9457 with the registry's code), or None."""
    if isinstance(body, dict) and isinstance(body.get("status"), int) and isinstance(body.get("code"), str):
        return body
    return None


class Verifier:
    def __init__(self, settings):
        self.instance = settings["instance"].removesuffix("/")
        self.cap = min(settings.get("max_lifetime_s", DEFAULT_CAP), DEFAULT_CAP)
        self.cache = {}  # key -> (outcome, value, received, lifetime)
        self.requests = 0

    def lookup(self, op, raw, now, replies):
        q = pre_check(op, raw)
        key = cache_key(op, q)
        entry = self.cache.get(key)
        if entry and now - entry[2] < entry[3]:
            return entry[0], entry[1], True, entry[3]
        try:
            outcome, value, lifetime = self.fetch(replies)
        except Failed as e:
            # R4: the registry could not answer and the cached answer is past its lifetime.
            if e.kind in ("unreachable", "unavailable") and entry:
                raise Failed("stale") from e
            raise
        if lifetime > 0:
            self.cache[key] = (outcome, value, now, lifetime)
        return outcome, value, False, lifetime

    def fetch(self, replies):
        retried = False
        while True:
            if not replies:
                raise AssertionError("the client sent a request the vector does not answer")
            r = replies.pop(0)
            if r.get("none"):
                raise AssertionError("the client sent a request where it must send none")
            self.requests += 1
            if "error" in r:
                raise Failed("server_key_not_pinned" if r["error"] == "tls_pin" else "unreachable")
            body = r["body"]
            raw = body.encode() if isinstance(body, str) else json.dumps(body).encode()
            if len(raw) > MAX_BODY:
                raise Failed("unreachable")
            try:
                doc = json.loads(raw) if raw else None
            except ValueError:
                doc = None
            status = r["status"]
            if status == 503:
                p = as_problem(doc)
                if p is None:
                    raise Failed("protocol")
                wait = r.get("headers", {}).get("retry-after", "").strip()
                if (not retried and p["code"] == "index_behind" and wait.isdigit()
                        and int(wait) <= MAX_RETRY_AFTER):
                    retried = True
                    continue
                raise Failed("unavailable", p["code"])
            return self.map(status, doc)

    def map(self, status, doc):
        if status == 200:
            if not isinstance(doc, dict) or not isinstance(doc.get("cache_max_age"), int):
                raise Failed("protocol")
            # R1: the answer must come from the pinned instance (one trailing slash ignored).
            if str(doc.get("instance", "")).removesuffix("/") != self.instance:
                raise Failed("wrong_instance")
            if not COMMIT.match(str(doc.get("registry_commit", ""))):
                raise Failed("protocol")
            return "found", doc, min(doc["cache_max_age"], self.cap)
        p = as_problem(doc)
        if status == 404:
            if p and p["code"] in ("key_not_found", "identity_not_found"):
                return "not_found", p, min(p.get("cache_max_age") or 0, self.cap)
            raise Failed("protocol")
        if status == 400 and p:
            raise Failed("invalid_query", p["code"])
        raise Failed("protocol")  # any other status, a redirect included


def status_at(key, t):
    """R5: recompute the status for the time of use."""
    s = key["status"]
    if s not in KNOWN:
        return "other"
    if s in ("unknown", "suspended", "provisional"):
        return s
    revoked, not_after = key.get("revoked"), key.get("not_after")
    if revoked and when(revoked["at"]) <= t:
        return "revoked"
    if not_after and when(not_after) <= t:
        return "expired"
    binding_until = key.get("binding_until")
    if binding_until and when(binding_until) <= t:
        return "lapsed"
    if t < when(key["not_before"]):
        return "not_yet_valid"
    return "active"


def valid(status, key):
    """R6: known key type, active key, active or disabling identity, CA absent or good."""
    return (key["key_type"] in KEY_TYPES and status == "active" and key["identity"]["status"] in ("active", "disabling")
            and key.get("ca_status") in (None, "good"))


def play(vector):
    v = Verifier(vector["client"])
    start = when(vector["start"])
    failures = []
    for n, step in enumerate(vector["steps"]):
        net = step["network"]
        replies = list(net) if isinstance(net, list) else [net]
        call, exp = step["call"], step["expect"]
        t = start + timedelta(seconds=step["at_s"])
        got = {"from_cache": False}
        try:
            outcome, value, cached, lifetime = v.lookup(call["op"], call["query"], step["at_s"], replies)
            got.update(outcome=outcome, from_cache=cached, lifetime_s=lifetime)
            if outcome == "found" and call["op"] == "key":
                s = status_at(value, t)
                got.update(status_at_at_s=s, valid_at_at_s=valid(s, value))
        except Failed as e:
            got.update(outcome="error", error=e.kind)
            if "code" in exp:
                got["code"] = e.code
        except AssertionError as e:
            failures.append(f"step {n}: {e}")
            continue
        got["requests_total"] = v.requests
        if got != exp:
            failures.append(f"step {n}: expected {exp}, got {got}")
    return failures


def main(folder):
    names = sorted(f for f in os.listdir(folder) if f.endswith(".json"))
    if not names:
        print(f"{folder}: no vectors", file=sys.stderr)
        return 1
    bad = 0
    for name in names:
        with open(os.path.join(folder, name), encoding="utf-8") as f:
            vector = json.load(f)
        for failure in play(vector):
            bad += 1
            print(f"FAIL {vector['id']}: {failure}", file=sys.stderr)
    print(f"{len(names)} vectors, {bad} failures")
    return 1 if bad else 0

if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1]))
