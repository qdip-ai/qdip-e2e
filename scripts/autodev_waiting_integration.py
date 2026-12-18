"""AutoDev snapshot refresh + issuer waiting reason: isolated real-stack integration.

Not an authentication test and not a Zitadel login. Runs the actual Core code:
real local MongoDB replica set, Controller HTTP handler, the issuer's real pass
(issue_pending_one) and real private listener (make_health_server), the real
Controller->issuer HTTP read, and the snapshot refresher. Bearer tokens are
RS256 JWTs signed with a throw-away key and verified against a local JWKS: they
prove the app-owned token/claims/role/tenant checks only, never the provider.
The ONLY fake is GitHub (portfolio.get_json and the read-only client's _get).

Safety: connects only to 127.0.0.1. Core hard-codes the database name
`autodev_staging`, so the script refuses to start when that database already
holds documents, and removes it again only after a run that began empty.
No staging/production Mongo, secret, AI call, GitHub write or real data.
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import socket
import subprocess
import sys
import threading
import time
import uuid
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

ROOT = Path(os.environ["QDIP_E2E_CORE_ROOT"]).resolve()
sys.path.insert(0, str(ROOT))
MONGO = "mongodb://127.0.0.1:" + os.environ.get("QDIP_E2E_LOCAL_MONGO_PORT", "27027") \
    + "/?directConnection=true"
REPO, ISSUE = "qdip-ai/qdip-core", 866
SOURCE = "app/dimensions/example_dimension.py"
PROJECT, ORG = "111111111111111111", "222222222222222222"
ISSUER_URL, AUDIENCE = "https://idp.example.test", "autodev-aud"
OPERATOR, VIEWER = "autodev-operator-sub", "autodev-viewer-sub"
ORIGIN = "https://autodev.example.test"
MODEL = "claude-pro/claude-sonnet-5.5"
HOST = "autodev-rr-permit-issuer.railway.internal"

os.environ.update({
    "AUTODEV_GENERIC_PROFILE_REPOSITORIES": REPO,
    "AUTODEV_GENERIC_DISPATCH_ENABLED": "true",
    "AUTODEV_GENERIC_RELEASE_ENABLED": "true",
    "AUTODEV_GENERIC_GRANT_READ_MONGODB_URI": MONGO,
    "AUTODEV_PUBLISHER_USER_ID": "12345",
})

import jwt  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402
from pymongo import MongoClient  # noqa: E402

try:
    from scripts.autodev import generic_permit_service as issuer  # noqa: E402
    from scripts.autodev import manual_commands  # noqa: E402
    from scripts.autodev.control_read_api import Handler  # noqa: E402
    from scripts.autodev.generic_permit_once import GenericPermitUnavailable  # noqa: E402
    from scripts.autodev.github_readback import GitHubReadOnlyHTTP  # noqa: E402
    from scripts.autodev.snapshot_refresh import refresh_stale_snapshots  # noqa: E402
    assert callable(issuer.make_health_server) and callable(manual_commands._read_issuer_waiting)
except (ImportError, AttributeError, AssertionError):
    # A Core without snapshot refresh / issuer waiting reasons is BLOCKED, never a PASS.
    print("BLOCKED: QDIP_E2E_CORE_ROOT lacks AutoDev snapshot refresh, the issuer waiting "
          "reason or the dual-stack listener (needs Core with qdip-core#870)")
    sys.exit(3)

RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, condition: bool, detail: str = "") -> None:
    RESULTS.append((name, bool(condition), detail))
    print(("PASS " if condition else "FAIL ") + name + (" :: " + detail if detail and not condition else ""),
          flush=True)


# --------------------------------------------------------------------- GitHub
class FakeGitHub:
    """The one fake: a mutable base branch head and one open, labelled Issue."""

    def __init__(self):
        self.sha = "a" * 40
        self.updated = "2026-12-17T13:29:49Z"
        self.title = "Example task"
        self.body = "AutoDev source: " + SOURCE + "\nChange the example."
        self.blob = b"VALUE = 1\n"
        self.calls = 0
        self.fail = False

    def issue(self):
        return {"number": ISSUE, "state": "open", "title": self.title, "body": self.body,
                "updated_at": self.updated, "user": {"login": "TarasGez", "id": 37795572},
                "labels": [{"name": "agent:ready"}]}

    def get_json(self, path, token="", **_):
        self.calls += 1
        if self.fail:
            raise ValueError("github unavailable")
        if path == "/repos/%s/issues/%d" % (REPO, ISSUE):
            return self.issue()
        if path == "/repos/%s/git/ref/heads/dev" % REPO:
            return {"object": {"sha": self.sha}}
        if path.startswith("/repos/%s/contents/%s" % (REPO, SOURCE)):
            git_sha = hashlib.sha1(b"blob %d\0" % len(self.blob) + self.blob,
                                   usedforsecurity=False).hexdigest()
            return {"type": "file", "path": SOURCE, "encoding": "base64", "sha": git_sha,
                    "content": base64.b64encode(self.blob).decode()}
        raise ValueError("unexpected GitHub path " + path)


GH = FakeGitHub()


# ------------------------------------------------------------ auth + servers
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PUBLIC = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(KEY.public_key()))
PUBLIC.update({"kid": "k1", "use": "sig", "alg": "RS256"})


class Jwks(BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"keys": [PUBLIC]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def token(sub=OPERATOR, role="autodev_operator", *, key=KEY, kid="k1", aud=AUDIENCE,
          iss=ISSUER_URL, project=PROJECT, org=ORG, exp=300, roles=True, alg="RS256"):
    now = int(time.time())
    claims = {"sub": sub, "iss": iss, "aud": aud, "iat": now, "exp": now + exp}
    if roles:
        claims["urn:zitadel:iam:org:project:%s:roles" % project] = {role: {org: "example.test"}}
    return jwt.encode(claims, key, algorithm=alg, headers={"kid": kid})


def serve(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


class Controller:
    def __init__(self, conf):
        jwks = serve(ThreadingHTTPServer(("127.0.0.1", 0), Jwks))
        self.jwks = jwks
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.conf = conf
        self.server.jwks = jwt.PyJWKClient("http://127.0.0.1:%d/jwks" % jwks.server_port,
                                           cache_jwk_set=True, lifespan=300, timeout=4)
        serve(self.server)
        self.port = self.server.server_port

    def call(self, method, path, body=None, *, bearer="", origin=ORIGIN, key=None):
        headers = {"Accept": "application/json"}
        if origin is not None:
            headers["Origin"] = origin
        if bearer:
            headers["Authorization"] = "Bearer " + bearer
        raw = None
        if body is not None:
            raw = json.dumps(body).encode()
            headers.update({"Content-Type": "application/json",
                            "Idempotency-Key": key or body["requestId"]})
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.request(method, path, body=raw, headers=headers)
            reply = conn.getresponse()
            payload = reply.read()
            try:
                return reply.status, json.loads(payload) if payload else None, payload.decode("utf-8", "replace")
            except ValueError:
                return reply.status, None, payload.decode("utf-8", "replace")
        finally:
            conn.close()


def reset_waiting_cache():
    manual_commands._waiting_cache = (-1e9, {})


class DualStackResolver:
    """HOST resolves IPv6 first (unusable here), then IPv4 loopback -> real fallback."""

    def __init__(self, port=8080):
        self.port = port
        self.real = socket.getaddrinfo

    def __call__(self, host, port, *args, **kwargs):
        if host == HOST:
            return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", self.port, 0, 0)),
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", self.port))]
        return self.real(host, port, *args, **kwargs)


def uuid4():
    return str(uuid.uuid4())


def main():
    client = MongoClient(MONGO, serverSelectionTimeoutMS=3000, retryWrites=False, tz_aware=True)
    hello = client.admin.command("hello")
    check("real MongoDB replica set is writable",
          bool(hello.get("setName")) and hello.get("isWritablePrimary") is True)
    existing = client["autodev_staging"]
    if any(existing[name].estimated_document_count() for name in existing.list_collection_names()):
        print("REFUSED: local database autodev_staging already holds documents; "
              "use a disposable Mongo (this script removes it after the run)")
        return 2
    db = client["autodev_staging"]
    journal, permits = db["autodev_manual_commands"], db["autodev_generic_permits"]

    conf = {
        "issuer": ISSUER_URL, "jwks": "unused", "audience": AUDIENCE, "project": PROJECT,
        "org": ORG, "subjects": frozenset(), "claude_pro_owner": OPERATOR, "origin": ORIGIN,
        "db": "autodev_staging", "uri": MONGO, "repos": frozenset({REPO}),
        "portfolio_repos": REPO, "portfolio_token": "fake-read-identity",
        "introspect_id": "", "introspect_secret": "", "manual_enabled": True,
        "manual_worker_enabled": True, "manual_writer_uri": MONGO,
        "manual_repos": frozenset({REPO}),
    }
    controller = Controller(conf)
    health = None
    try:
        health = serve(issuer.make_health_server(8080))
    except OSError as error:
        print("cannot bind issuer listener on :8080", error)
        return 2
    check("issuer listener serves both IPv4 and IPv6 when the host supports it",
          health.address_family == (socket.AF_INET6 if socket.has_dualstack_ipv6() else socket.AF_INET))

    issuer_env = {
        "AUTODEV_GENERIC_ACTIVATED_AT_EPOCH": str(int(time.time()) - 3600),
        "AUTODEV_PERMIT_ISOLATION_WITNESS_KEY_HEX": "11" * 32,
        "AUTODEV_PERMIT_SIGNING_KEY_HEX": "22" * 32,
        "AUTODEV_PERMIT_GITHUB_READ_TOKEN": "fake-read-identity",
        "AUTODEV_GENERIC_PROFILE_REPOSITORIES": REPO,
    }
    reader = GitHubReadOnlyHTTP("fake-read-identity")

    def refuse_witness(job, key):
        # The broker/verifier witness is an external service: it is down here.
        raise GenericPermitUnavailable("independent witness unavailable")

    def issuer_pass():
        """One real pass exactly as consume() runs it, minus the sleep loop."""
        waiting = issuer.new_waiting()
        reasons: list[str] = []
        issued = issuer.issue_pending_one(
            journal, permits, permits, issuer_env, read=reader,
            witness=refuse_witness,
            publisher_ready=lambda _repo: True, note=reasons.append, waiting=waiting)
        issuer._publish_waiting(waiting, int(time.time()))
        return issued, waiting, reasons

    mutation = os.environ.get("QDIP_E2E_MUTATION", "")
    patches = [
        patch("scripts.autodev.portfolio.get_json", GH.get_json),
        patch.object(GitHubReadOnlyHTTP, "_get",
                     lambda self, path, absent_ok=False: GH.get_json(path)),
        patch("socket.getaddrinfo", DualStackResolver()),
        patch.object(manual_commands, "broker_runtime_ready", return_value=True),
    ]
    if mutation == "no_annotate":
        patches.append(patch("scripts.autodev.execution_attempts.annotate_waiting", lambda *_: None))
    elif mutation == "refresh_ignores_reservations":
        patches.append(patch("scripts.autodev.execution_attempts._slot_id", lambda _t: "execution-slot:none"))
    elif mutation == "role_not_checked":
        patches.append(patch("scripts.autodev.control_read_api.authorize_claims",
                             lambda claims, conf, role_name="autodev_operator": claims["sub"]))
    elif mutation == "trust_any_issuer_view":
        patches.append(patch.object(manual_commands, "_read_issuer_waiting", lambda: {
            "global": None, "repositories": {}, "attempts": {"execution-attempt:" + "9" * 64: "SNAPSHOT_STALE",
                                                              "ghp": "TOKEN ghp_secret"}}))
    for p in patches:
        p.start()
    op = token()
    try:
        # ---- 1. owner prepares a snapshot at head A
        prep = uuid4()
        status, body, _ = controller.call("POST", "/v1/autodev/manual-launch/prepare", {
            "repository": REPO, "issueNumber": ISSUE, "requestId": prep}, bearer=op)
        check("prepare accepted through the real Controller", status == 202 or status == 200, str((status, body)))
        snap_a = journal.find_one({"recordType": "TASK_SNAPSHOT", "repository": REPO})
        check("snapshot pins head A", snap_a is not None and snap_a["baseSha"] == "a" * 40)

        # ---- 2. dev moves to B: the OLD snapshot must not be approvable (gate intact)
        GH.sha = "b" * 40
        status, body, _ = controller.call("POST", "/v1/autodev/attempts/request", {
            "snapshotId": snap_a["_id"], "requestId": uuid4(), "model": MODEL}, bearer=op)
        check("approval of a stale snapshot is refused", status in (400, 409, 422),
              str((status, body)))
        check("a refused approval creates no reservation",
              journal.count_documents({"recordType": "EXECUTION_RESERVATION"}) == 0)

        # ---- 3. refresher brings a fresh snapshot BEFORE approval, nothing else
        before = {"reservations": journal.count_documents({"recordType": "EXECUTION_RESERVATION"}),
                  "permits": permits.count_documents({})}
        refreshed = refresh_stale_snapshots(journal, conf, log=lambda _t: None)
        snap_b = journal.find_one({"recordType": "TASK_SNAPSHOT", "baseSha": "b" * 40})
        check("refresher inserts exactly one snapshot at head B", refreshed == 1 and snap_b is not None)
        check("refreshed snapshot is auditable and scoped",
              snap_b is not None and snap_b.get("refreshedFrom") == snap_a["_id"]
              and snap_b["status"] == "SCOPED" and snap_b["intakeOnly"] is True
              and snap_b["issueRevision"] == snap_a["issueRevision"])
        check("refresher wrote no reservation and no permit",
              before == {"reservations": journal.count_documents({"recordType": "EXECUTION_RESERVATION"}),
                         "permits": permits.count_documents({})})
        check("a second pass is a no-op", refresh_stale_snapshots(journal, conf, log=lambda _t: None) == 0)
        old = journal.find_one({"_id": snap_a["_id"]})
        check("the older snapshot is kept unchanged as evidence",
              old is not None and old["baseSha"] == "a" * 40)

        # ---- 4. owner approves the refreshed snapshot (the only approval)
        status, body, _ = controller.call("POST", "/v1/autodev/attempts/request", {
            "snapshotId": snap_b["_id"], "requestId": uuid4(), "model": MODEL}, bearer=op)
        check("owner approval of the refreshed snapshot is accepted",
              status in (200, 201, 202) and (body or {}).get("status") == "AWAITING_APPROVAL",
              str((status, body)))
        slot = journal.find_one({"recordType": "EXECUTION_RESERVATION"})
        attempt = slot["attemptId"] if slot else ""
        check("reservation pins the approved snapshot",
              slot is not None and slot["snapshotId"] == snap_b["_id"] and slot["baseSha"] == "b" * 40)

        # ---- 5. approved + head unchanged: issuer has no stale reason; journal has no code
        issued, waiting, reasons = issuer_pass()
        check("current snapshot passes the real preflight and reaches the witness step",
              waiting["attempts"].get(attempt) == "CHECK_UNAVAILABLE" and permits.count_documents({}) == 0,
              str((waiting, reasons)))
        reset_waiting_cache()
        status, body, _ = controller.call("GET", "/v1/autodev/attempts", bearer=op)
        check("attempts journal readable through real JWT auth", status == 200 and len(body["items"]) == 1)

        # ---- 6. dev moves to C AFTER approval: reason shows, nothing is re-approved or rewritten
        GH.sha = "c" * 40
        reservation_before = journal.find_one({"_id": slot["_id"]})
        issued, waiting, reasons = issuer_pass()
        check("real preflight refuses the stale approval, issues no grant",
              issued is False and permits.count_documents({}) == 0)
        check("issuer names the exact attempt SNAPSHOT_STALE (real refusal chain)",
              waiting["attempts"].get(attempt) == "SNAPSHOT_STALE", str((waiting, reasons)))
        # real Controller -> real issuer over HTTP, IPv6-first resolution falls back to IPv4
        reset_waiting_cache()
        status, body, text = controller.call("GET", "/v1/autodev/attempts", bearer=op)
        item = body["items"][0] if status == 200 and body["items"] else {}
        check("Controller returns waitingCode SNAPSHOT_STALE read from the real issuer endpoint",
              item.get("waitingCode") == "SNAPSHOT_STALE" and item.get("status") == "AWAITING_APPROVAL",
              str((status, item)))
        check("annotation changes no status, identity or storage",
              journal.find_one({"_id": slot["_id"]}) == reservation_before
              and {k: item[k] for k in ("attemptId", "snapshotId", "repository", "issueNumber")}
              == {"attemptId": attempt, "snapshotId": snap_b["_id"], "repository": REPO,
                  "issueNumber": ISSUE})
        check("response exposes only closed fields (no Issue text, tokens, hosts)",
              "Example task" not in text and "fake-read-identity" not in text
              and "railway.internal" not in text and "GenericPermitUnavailable" not in text)

        # ---- 7. an approved reservation is never replaced by the refresher
        refreshed = refresh_stale_snapshots(journal, conf, log=lambda _t: None)
        check("refresher leaves an owner-approved Issue alone (re-approval stays with the owner)",
              refreshed == 0 and journal.count_documents({"recordType": "TASK_SNAPSHOT"}) == 2
              and journal.find_one({"_id": slot["_id"]}) == reservation_before)

        # ---- 8. owner cancels before AI call (fixture state), refresher may then prepare C
        journal.update_one({"_id": slot["_id"]}, {"$set": {
            "status": "CANCELLED", "cancelReason": "PROJECT_SLOT_PRE_DISPATCH",
            "recoveryId": uuid4(), "providerCallPossible": False}})
        refreshed = refresh_stale_snapshots(journal, conf, log=lambda _t: None)
        snap_c = journal.find_one({"recordType": "TASK_SNAPSHOT", "baseSha": "c" * 40})
        check("after a pre-dispatch cancel the refresher prepares head C (still no approval)",
              refreshed == 1 and snap_c is not None
              and journal.count_documents({"recordType": "EXECUTION_RESERVATION", "status": "AWAITING_APPROVAL"}) == 0)
        status, body, _ = controller.call("POST", "/v1/autodev/attempts/request", {
            "snapshotId": snap_c["_id"], "requestId": uuid4(), "model": MODEL}, bearer=op)
        check("fresh owner approval of head C is accepted (re-approval, new attempt)",
              status in (200, 201, 202) and body["attemptId"] != attempt, str((status, body)))
        new_attempt = body["attemptId"] if body else ""
        # the previous attempt's code must not follow the new attempt
        reset_waiting_cache()
        status, body, _ = controller.call("GET", "/v1/autodev/attempts", bearer=op)
        codes = {i["attemptId"]: i.get("waitingCode") for i in body["items"]}
        check("old attempt's reason is not attached to the new attempt",
              codes.get(new_attempt) is None and attempt not in codes, str(codes))

        # ---- 9. Issue content change after approval -> not refreshed, owner decides
        GH.updated = "2026-12-18T10:00:00Z"
        GH.sha = "d" * 40
        before_snaps = journal.count_documents({"recordType": "TASK_SNAPSHOT"})
        # the new approval exists, so nothing is refreshed anyway; also assert pre-approval case below
        check("changed Issue + approved task: nothing refreshed",
              refresh_stale_snapshots(journal, conf, log=lambda _t: None) == 0
              and journal.count_documents({"recordType": "TASK_SNAPSHOT"}) == before_snaps)
        # fresh task without reservation: a changed revision must NOT be auto-refreshed
        journal.delete_many({"recordType": "EXECUTION_RESERVATION"})  # disposable DB fixture
        check("changed Issue revision is never auto-refreshed (owner must re-prepare)",
              refresh_stale_snapshots(journal, conf, log=lambda _t: None) == 0)
        GH.fail = True
        check("GitHub outage during refresh fails closed (no write)",
              refresh_stale_snapshots(journal, conf, log=lambda _t: None) == 0
              and journal.count_documents({"recordType": "TASK_SNAPSHOT"}) == before_snaps)
        GH.fail = False
        GH.updated = "2026-12-17T13:29:49Z"
        GH.sha = "c" * 40

        # ---- 10. authorization on the real HTTP boundary
        reset_waiting_cache()
        path = "/v1/autodev/attempts"
        cases = {
            "no token": dict(bearer=""),
            "garbage token": dict(bearer="x" * 40),
            "signed by another key": dict(bearer=token(key=OTHER_KEY)),
            "wrong audience": dict(bearer=token(aud="other")),
            "wrong issuer": dict(bearer=token(iss="https://evil.example.test")),
            "expired": dict(bearer=token(exp=-300)),
            "no roles": dict(bearer=token(roles=False)),
            "role in another organization": dict(bearer=token(org="999")),
            "role in another project": dict(bearer=token(project="999")),
            "viewer role on attempts": dict(bearer=token(sub=VIEWER, role="autodev_viewer")),
            "foreign origin": dict(bearer=op, origin="https://evil.example.test"),
        }
        for name, kwargs in cases.items():
            status, body, text = controller.call("GET", path, **kwargs)
            # An opaque (non-JWT) token goes to Zitadel introspection, which is
            # deliberately unconfigured in this fixture: that path fails closed with 503.
            expected = (403, 503) if name == "garbage token" else (403,)
            check("GET attempts denied: " + name,
                  status in expected and "waitingCode" not in text and "execution-attempt" not in text,
                  str((status, text[:80])))
        hs = jwt.encode({"sub": OPERATOR, "iss": ISSUER_URL, "aud": AUDIENCE,
                         "iat": int(time.time()), "exp": int(time.time()) + 300,
                         "urn:zitadel:iam:org:project:%s:roles" % PROJECT:
                             {"autodev_operator": {ORG: "x"}}},
                        json.dumps(PUBLIC), algorithm="HS256", headers={"kid": "k1"})
        status, _, text = controller.call("GET", path, bearer=hs)
        check("GET attempts denied: HS256 key-confusion token", status == 403, str(status))
        for name, kwargs in (("no token", dict(bearer="")), ("viewer role", dict(
                bearer=token(sub=VIEWER, role="autodev_viewer"))),
                ("foreign origin", dict(bearer=op, origin="https://evil.example.test")),
                ("missing origin", dict(bearer=op, origin=None))):
            status, body, _ = controller.call("POST", "/v1/autodev/attempts/request", {
                "snapshotId": snap_c["_id"], "requestId": uuid4(), "model": MODEL}, **kwargs)
            check("POST approval denied: " + name, status == 403, str((status, body)))
        stranger = token(sub="other-operator")
        status, body, _ = controller.call("POST", "/v1/autodev/attempts/request", {
            "snapshotId": snap_c["_id"], "requestId": uuid4(), "model": MODEL}, bearer=stranger)
        check("Claude Pro launch denied for a non-owner operator",
              status == 403 and (body or {}).get("code") == "CLAUDE_PRO_OWNER_REQUIRED", str((status, body)))
        check("denied calls created no reservation",
              journal.count_documents({"recordType": "EXECUTION_RESERVATION"}) == 0)

        # ---- 11. hostile issuer: nothing outside the closed contract is echoed
        # re-approve so there is an AWAITING_APPROVAL item to annotate
        status, body, _ = controller.call("POST", "/v1/autodev/attempts/request", {
            "snapshotId": snap_c["_id"], "requestId": uuid4(), "model": MODEL}, bearer=op)
        approved = body["attemptId"] if status in (200, 201, 202) else ""
        check("re-approval for hostile-issuer phase is accepted", bool(approved), str((status, body)))
        stranger_attempt = "execution-attempt:" + "9" * 64
        now = int(time.time())

        def rogue(payload_bytes, *, length=None, ctype="application/json"):
            class Rogue(BaseHTTPRequestHandler):
                def do_GET(self):
                    self.send_response(200)
                    self.send_header("Content-Type", ctype)
                    self.send_header("Content-Length", str(len(payload_bytes) if length is None else length))
                    self.end_headers()
                    self.wfile.write(payload_bytes)

                def log_message(self, *_):
                    pass
            return serve(ThreadingHTTPServer(("127.0.0.1", 0), Rogue))

        def view(**change):
            base = {"component": "autodev-generic-permit-issuer", "updatedAtEpoch": now,
                    "global": None, "repositories": {}, "attempts": {approved: "SNAPSHOT_STALE"}}
            base.update(change)
            return json.dumps(base).encode()

        hostile = {
            "unknown code": view(attempts={approved: "TOKEN ghp_secret"}),
            "extra key": json.dumps({**json.loads(view()), "debug": "x"}).encode(),
            "wrong component": view(component="autodev-rr-permit-issuer"),
            "stale timestamp": view(updatedAtEpoch=now - 3600),
            "future timestamp": view(updatedAtEpoch=now + 3600),
            "global code unknown": view(**{"global": "boom"}),
            "path-traversal repository": view(repositories={"../x": "REPOSITORY_BUSY"}),
            "malformed attempt id": view(attempts={"execution-attempt:zz": "SNAPSHOT_STALE"}),
            "not json": b"<html>",
            "not an object": b"[]",
        }
        for name, payload in hostile.items():
            server = rogue(payload)
            resolver = DualStackResolver(port=server.server_port)
            with patch("socket.getaddrinfo", resolver):
                reset_waiting_cache()
                status, body, text = controller.call("GET", "/v1/autodev/attempts", bearer=op)
            server.shutdown()
            check("hostile issuer view dropped whole: " + name,
                  status == 200 and all("waitingCode" not in i for i in body["items"])
                  and "ghp_secret" not in text, str((status, text[:100])))
        # truncated and mislabelled bodies
        for name, kwargs in (("length mismatch", dict(length=5000)),
                             ("oversize", dict(payload_bytes=None)),
                             ("wrong content type", dict(ctype="text/html"))):
            payload = (b"x" * 5000) if name == "oversize" else view()
            server = rogue(payload, length=kwargs.get("length"), ctype=kwargs.get("ctype", "application/json"))
            with patch("socket.getaddrinfo", DualStackResolver(port=server.server_port)):
                reset_waiting_cache()
                try:
                    status, body, text = controller.call("GET", "/v1/autodev/attempts", bearer=op)
                except Exception as error:  # a short body must not hang the Controller
                    status, body, text = 0, {"items": []}, repr(error)
            server.shutdown()
            check("hostile issuer framing dropped: " + name,
                  status == 200 and all("waitingCode" not in i for i in body["items"]), str((status, text[:80])))
        # another attempt's reason must not be attached to this journal
        server = rogue(view(attempts={stranger_attempt: "SNAPSHOT_STALE"}))
        with patch("socket.getaddrinfo", DualStackResolver(port=server.server_port)):
            reset_waiting_cache()
            status, body, text = controller.call("GET", "/v1/autodev/attempts", bearer=op)
        server.shutdown()
        check("a reason for an attempt outside the journal is neither attached nor echoed",
              status == 200 and all("waitingCode" not in i for i in body["items"])
              and stranger_attempt not in text)
        # issuer down: journal still served, no reason, bounded latency
        with patch("socket.getaddrinfo", DualStackResolver(port=1)):
            reset_waiting_cache()
            started = time.monotonic()
            status, body, _ = controller.call("GET", "/v1/autodev/attempts", bearer=op)
            elapsed = time.monotonic() - started
        check("issuer unreachable: journal still 200 without a reason",
              status == 200 and all("waitingCode" not in i for i in body["items"]))
        check("issuer unreachable: added latency is bounded (< 2.5 s)", elapsed < 2.5, "%.2fs" % elapsed)
        reset_waiting_cache()
        status, body, _ = controller.call("GET", "/v1/autodev/attempts", bearer=op)
        check("real issuer endpoint serves the same view again after the outage",
              status == 200)
    finally:
        for p in reversed(patches):
            p.stop()
        controller.server.shutdown()
        if health:
            health.shutdown()
        client.drop_database("autodev_staging")
        client.close()
    failed = [name for name, ok, _ in RESULTS if not ok]
    try:
        sha = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True,
                             text=True, timeout=10, check=False).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        sha = ""
    print("AUTODEV_WAITING_INTEGRATION_CORE_SHA=" + (sha or "UNKNOWN"))
    print("AUTODEV_WAITING_INTEGRATION_CHECKS=%d FAILED=%d" % (len(RESULTS), len(failed)))
    for name in failed:
        print("FAILED:", name)
    print("AUTODEV_WAITING_INTEGRATION=" + ("PASS" if not failed else "FAIL"))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
