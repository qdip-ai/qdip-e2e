"""Independent loopback customer MCP E2E; only the identity provider is synthetic.

Run on the existing isolated E2E runner with pinned product checkouts and native Mongo.
No production credentials, live customer data or mocked service responses. Actual scoped Worker and Kernel.
"""
from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

ISSUER = "https://identity.example.invalid"
PROJECT, MCP_PROJECT, EXTERNAL_ORG = "202", "100", "456"
APP, OWNER, CLIENT, AGENT, CLAUDE = "301", "9000", "8000", "123456", "123457"
SUBJECTS = {"a": "9001", "b": "9002"}
PRO_OWNER_SUBJECT, PRO_WORKER_SUBJECT = "9010", "9011"
PLUGIN = "qdip-serviceops"
CAPABILITY = "serviceops.assignment.propose"
ORG = "aaaa0000-aaaa-4000-8000-aaaaaaaaaaaa"
CORE_URL, SO_URL = "https://127.0.0.1:18443", "https://127.0.0.1:18444"
MCP_METADATA = "/.well-known/oauth-protected-resource/mcp"
METADATA_ORIGIN = "http://127.0.0.1:18445"
MCP_RESOURCE = "https://mcp.qdip.ai/mcp"
MONGO = "mongodb://127.0.0.1:27019/qdip_mcp_customer_e2e?replicaSet=rrtest&directConnection=true"


def run_core():
    import httpx
    import uvicorn
    from app.api.v1 import private_resource_access as access
    from app.core.tenant import application_ownership as ownership
    from app.main import app
    from app.ops.zitadel_application_ownership import VerifiedApplicationOwner
    from app.ops.zitadel_user_introspection import verify_zitadel_subject

    async def verify_owner(**kwargs):
        assert kwargs == dict(issuer=ISSUER, organization_id=EXTERNAL_ORG,
                              application_id=APP, owner_subject=OWNER)
        return VerifiedApplicationOwner(issuer=ISSUER, organization_id=EXTERNAL_ORG,
            application_id=APP, project_id=PROJECT, owner_subject=OWNER, oidc_client_id=CLIENT)

    def identity_provider(request):
        from urllib.parse import parse_qs
        token = parse_qs(request.content.decode()).get("token", [""])[0]
        subject, agent = next(((value, client) for name, value in SUBJECTS.items()
                               for suffix, client in (("", AGENT), ("-claude", CLAUDE))
                               if token == f"fixture-customer-{name}{suffix}-token"), (None, None))
        if not subject and token.count(".") == 2 and os.environ.get("SO_MCP_PRO_WORKER_E2E") == "1":
            import jwt
            try:
                claims = jwt.decode(token, Path(os.environ["E2E_JWT_PUBLIC"]).read_bytes(),
                    algorithms=["RS256"], audience=[PROJECT, MCP_PROJECT], issuer=ISSUER,
                    options={"require": ["iss", "aud", "sub", "iat", "exp"]})
                if (claims["sub"] == PRO_WORKER_SUBJECT and claims["client_id"] == AGENT
                        and set(claims["aud"]) == {PROJECT, MCP_PROJECT}):
                    return httpx.Response(200, json={"active": True, **claims})
            except (jwt.InvalidTokenError, KeyError, TypeError):
                pass
        if not subject and token.count(".") == 2:
            import jwt
            try:
                claims = jwt.decode(token, Path(os.environ["E2E_JWT_PUBLIC"]).read_bytes(),
                    algorithms=["RS256"], audience=MCP_PROJECT, issuer=ISSUER,
                    options={"require": ["iss", "aud", "sub", "iat", "exp"]})
                if claims["sub"] == OWNER and claims["client_id"] == CLIENT:
                    return httpx.Response(200, json={"active": True, "token_type": "Bearer",
                                                    "scope": "openid", **claims})
            except (jwt.InvalidTokenError, KeyError, TypeError):
                pass
        now = int(time.time())
        return httpx.Response(200, json={"active": bool(subject), "sub": subject,
            "iss": ISSUER, "aud": [PROJECT, MCP_PROJECT], "client_id": agent,
            "token_type": "Bearer", "iat": now-10, "exp": now+600, "scope": "openid"})

    async def verify(token, **kwargs):
        return await verify_zitadel_subject(token, **kwargs,
            transport=httpx.MockTransport(identity_provider))

    ownership.verify_application_owner = verify_owner
    access.verify_zitadel_subject = verify
    uvicorn.run(app, host="127.0.0.1", port=18443, lifespan="off",
                ssl_certfile=os.environ["E2E_CERT"], ssl_keyfile=os.environ["E2E_TLS_KEY"],
                access_log=False)


def run_so():
    import httpx
    import uvicorn
    from cryptography.hazmat.primitives import serialization
    from serviceops_api import auth
    from serviceops_api.app import app, http_client, kernel_http_client

    public = serialization.load_pem_public_key(Path(os.environ["E2E_JWT_PUBLIC"]).read_bytes())
    from serviceops_identity_fixture import install_serviceops_identity_fixture
    install_serviceops_identity_fixture(auth, public)
    # Redirect only the fixed public metadata URL to the real isolated MCP
    # handler. This is test DNS routing, not a mocked metadata response.
    def route_metadata(request):
        if request.url.host == "mcp.qdip.ai":
            assert str(request.url) == "https://mcp.qdip.ai" + MCP_METADATA
            assert request.method == "GET"
            assert "Authorization" not in request.headers and "X-API-Key" not in request.headers
            request.url = httpx.URL(METADATA_ORIGIN + MCP_METADATA)
            request.headers["Host"] = "mcp.qdip.ai"

    def status_only(response):
        if response.request.url.path.endswith("/customer-delegations/principal"):
            print(f"SO_MCP_CORE_PRINCIPAL_HTTP={response.status_code}", flush=True)

    async def solver_status(response):
        if response.request.url.path.endswith("/invoke"):
            print(f"SO_MCP_KERNEL_HTTP={response.status_code}", flush=True)

    def isolated_http():
        with httpx.Client(verify=os.environ["E2E_CERT"], trust_env=False,
                          event_hooks={"request": [route_metadata], "response": [status_only]},
                          timeout=10, follow_redirects=False) as client:
            yield client

    async def isolated_solver():
        async with httpx.AsyncClient(verify=os.environ['E2E_CERT'], trust_env=False, follow_redirects=False,
                                     event_hooks={'response': [solver_status]}) as client:
            yield client

    app.dependency_overrides[http_client] = isolated_http
    app.dependency_overrides[kernel_http_client] = isolated_solver
    uvicorn.run(app, host="127.0.0.1", port=18444, lifespan="off",
                ssl_certfile=os.environ["E2E_CERT"], ssl_keyfile=os.environ["E2E_TLS_KEY"],
                access_log=False)


def wait_http(process, url, cert, health_path, headers=None):
    import httpx
    with httpx.Client(verify=cert, timeout=1, trust_env=False) as client:
        for _ in range(100):
            if process.poll() is not None:
                raise RuntimeError("service terminated")
            try:
                if client.get(url + health_path, headers=headers).status_code == 200:
                    return
            except httpx.HTTPError:
                pass
            time.sleep(.2)
    raise RuntimeError("service unavailable")


def scenario(core_path, so_path, mcp_path):
    import httpx
    import jwt
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from pymongo import MongoClient
    from serviceops_api import plans
    from serviceops_api.auth import link_identity
    from serviceops_core import ServiceOpsCore

    assert os.environ.get("GITHUB_ACTIONS") == "true"
    script = Path(__file__).resolve()
    warsaw = ZoneInfo("Europe/Warsaw")
    day = datetime.now(warsaw).date() + timedelta(days=1)
    slots = {hour: datetime(day.year, day.month, day.day, hour, tzinfo=warsaw).isoformat()
             for hour in (9, 10, 11)}
    key = secrets.token_hex(32)
    worker_key = secrets.token_hex(32)
    # Pin the expected manifest independently before the actual SDK registers.
    sys.path.insert(0, str(so_path / 'worker'))
    from serviceops_worker.__main__ import INPUT_SCHEMA
    from app.plugins.registration_catalog import registration_digest, remote_catalog_id
    # The actual Dockerfile creates an artifact digest for current Worker
    # releases. Read it from the exact image, never invent a fixture digest.
    worker_image = "qdip-serviceops-mcp-e2e-worker:fixture"
    worker_name = "qdip-serviceops-mcp-e2e-worker"
    artifact = subprocess.check_output(
        ["docker", "run", "--rm", "--entrypoint", "sh", worker_image, "-c",
         "if test -f /worker/release.sha256; then cat /worker/release.sha256; fi"],
        text=True).strip()
    if "release.sha256" in (so_path / "worker/Dockerfile").read_text():
        assert re.fullmatch(r"[a-f0-9]{64}", artifact)
    expected_digest = registration_digest({
        'kind': 'remote', 'tenant_id': ORG, 'plugin_id': PLUGIN, 'version': '0.1.0',
        'worker_key_id': 'fixture-worker', 'manifest_version': '1.0.0',
        **({"artifact_sha256": artifact} if artifact else {}),
        'capabilities': {CAPABILITY: '1'},
        'capability_contracts': {CAPABILITY: {'version': '1', 'required_scopes': [], 'input_schema': INPUT_SCHEMA}},
    })
    with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as tmp:
        tmp = Path(tmp)
        cert, tls_key, jwt_public = (tmp / name for name in ("cert.pem", "tls.key", "jwt.pem"))
        subprocess.run(["openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048",
                        "-keyout", str(tls_key), "-out", str(cert), "-days", "1",
                        "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
                        "-addext", "basicConstraints=critical,CA:TRUE"], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        signer = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        jwt_public.write_bytes(signer.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        pro_worker = os.environ.get("SO_MCP_PRO_WORKER_E2E") == "1"
        fixture_budget = "500" if pro_worker or os.environ.get("SO_MCP_TASK_EXECUTION_E2E") == "1" else "300"
        env = dict(os.environ, E2E_CERT=str(cert), E2E_TLS_KEY=str(tls_key),
            E2E_FIXTURE_DAY=day.isoformat(), E2E_FIXTURE_SLOT_09=slots[9],
            E2E_FIXTURE_SLOT_10=slots[10], E2E_FIXTURE_SLOT_11=slots[11],
            E2E_FIXTURE_WARRANTY_END=(day + timedelta(days=365)).isoformat(),
            E2E_JWT_PUBLIC=str(jwt_public), SSL_CERT_FILE=str(cert), NODE_EXTRA_CA_CERTS=str(cert),
            # The synthetic matrix compresses multiple companies/providers into seconds.
            # Keep the limiter active but budget the fixture's aggregate write burst.
            DIP_RATE_LIMIT_WRITE=fixture_budget, DIP_RATE_LIMIT_READ=fixture_budget,
            # This runner also shares one pre-auth socket-peer bucket across all synthetic identities.
            REMOTE_PREAUTH_REQUESTS_PER_MINUTE=fixture_budget,
            MONGODB_URL=MONGO, API_KEY=secrets.token_hex(32), ZITADEL_ISSUER=ISSUER,
            ZITADEL_PROJECT_ID=MCP_PROJECT, ZITADEL_INTROSPECTION_CLIENT_ID="fixture",
            ZITADEL_INTROSPECTION_CLIENT_SECRET="fixture",
            ZITADEL_PRIVATE_RESOURCE_ALLOWED_CLIENT_IDS=CLIENT,
            SERVICEOPS_DB_PATH=str(tmp / "serviceops.sqlite"), SERVICEOPS_OIDC_ISSUER=ISSUER,
            SERVICEOPS_OIDC_AUDIENCE=PROJECT, SERVICEOPS_OIDC_CLIENT_ID=CLIENT,
            SERVICEOPS_QDIP_GATEWAY_URL=CORE_URL, SERVICEOPS_QDIP_CALLER_KEY=key,
            SERVICEOPS_MCP_CHATGPT_CLIENT_ID=AGENT, SERVICEOPS_MCP_CLAUDE_CLIENT_ID=CLAUDE,
            SERVICEOPS_MCP_CORE_AUDIENCE=PROJECT, SERVICEOPS_MCP_APPLICATION_ID=APP,
            SERVICEOPS_BOOTSTRAP_OWNER_SUBJECT=OWNER,
            MCP_RESOURCE_URL=MCP_RESOURCE, MCP_OAUTH_PROFILE="zitadel_project_roles",
            MCP_ZITADEL_PROJECT_ID=MCP_PROJECT, MCP_ZITADEL_ORGANIZATION_ID=EXTERNAL_ORG,
            MCP_ALLOWED_CLIENT_IDS=AGENT+","+CLAUDE, QDIP_GATEWAY_URL=CORE_URL, QDIP_API_KEY=key,
            MCP_SERVICEOPS_ORIGIN=SO_URL, QDIP_TRUSTED_REMOTE_MANIFESTS=expected_digest)
        # Unique synthetic database name; refuse to overwrite any existing records.
        mongo = MongoClient(MONGO, serverSelectionTimeoutMS=5000)
        db = mongo.get_default_database()
        assert not db.list_collection_names()
        db["organizations"].insert_one({"id": ORG, "status": "active",
            "identity_provider": "zitadel", "zitadel_issuer": ISSUER,
            "zitadel_organization_id": EXTERNAL_ORG})
        db["org_api_keys"].insert_one({"id": "fixture-scoped", "org_id": ORG,
            "key_hash": hashlib.sha256(key.encode()).hexdigest(), "revoked_at": None,
            "scopes": ["plugins:read", "plugins:execute"], "plugin_id": PLUGIN,
            "allowed_capabilities": [CAPABILITY]})
        db["org_api_keys"].insert_one({"id": "fixture-worker", "org_id": ORG,
            "key_hash": hashlib.sha256(worker_key.encode()).hexdigest(), "revoked_at": None,
            "scopes": ["plugins:register"], "plugin_id": PLUGIN,
            "allowed_capabilities": [CAPABILITY]})
        db["sdk_application_owners"].insert_one({"organization_id": ORG, "plugin_id": PLUGIN,
            "zitadel_issuer": ISSUER, "zitadel_organization_id": EXTERNAL_ORG,
            "zitadel_application_id": APP, "zitadel_project_id": PROJECT,
            "owner_subject": OWNER, "oidc_client_id": CLIENT, "status": "active"})
        grants = db["sdk_application_delegations"]
        grant = grants.insert_one({"organization_id": ORG, "plugin_id": PLUGIN,
            "agent_client_id": AGENT, "issuer": ISSUER, "owner_subject": OWNER,
            "application_id": APP, "owner_client_id": CLIENT, "status": "active",
            "expires_at": (datetime.now(timezone.utc)+timedelta(hours=1)).isoformat(),
            "capabilities": [{"capability_id": CAPABILITY, "capability_version": "1"}]}).inserted_id
        second = grants.find_one({"_id": grant})
        second.pop("_id")
        second["agent_client_id"] = CLAUDE
        grants.insert_one(second)
        print("SO_MCP_PHASE=MONGO_SEEDED", flush=True)
        core = ServiceOpsCore(env["SERVICEOPS_DB_PATH"])
        try:
            for name, count in (("a", 1), ("b", 2)):
                company = f"tenant-{name}"
                owner = core.bootstrap(company, f"owner-{name}")
                link_identity(core, issuer=ISSUER, subject=SUBJECTS[name],
                              organization_id=company, membership_id=f"owner-{name}")
                core.add_member(owner, f"worker-{name}", "worker")
                core.save_member_profile(owner, f"worker-{name}", display_name="Synthetic worker",
                                         availability={"days": list(range(7))})
                core.create_customer(owner, f"client-{name}", "Synthetic customer")
                version = core.publish_workflow(owner, f"workflow-{name}", 1, {
                    "name": "Synthetic workflow", "customer_acceptance": False,
                    "stages": [{"id": "stage", "name": "Stage"}],
                    "tasks": [{"id": "task", "stage_id": "stage", "name": "Task", "skills": []}]})
                for n in range(count):
                    order = core.create_order(owner, f"client-{name}", version, "Synthetic order",
                                              order_id=f"order-{name}-{n}", key=f"order-{n}")
                    order = core.update_order(owner, order.id, order.revision, subject=order.subject,
                        context=order.context, scheduled_at=slots[9],
                        due_at=None, key=f"schedule-{n}")
                    core.confirm_order(owner, order.id, order.revision, key=f"confirm-{n}")
            plans.start_trial(core, "tenant-b", "fixture")
            core.bootstrap("tenant-platform", "owner-platform")
            link_identity(core, issuer=ISSUER, subject=OWNER,
                          organization_id="tenant-platform", membership_id="owner-platform")
            if pro_worker:
                company = "tenant-worker"
                owner = core.bootstrap(company, "e2e-worker-owner")
                link_identity(core, issuer=ISSUER, subject=PRO_OWNER_SUBJECT,
                              organization_id=company, membership_id="e2e-worker-owner")
                for member in ("e2e-worker-self", "e2e-worker-colleague"):
                    core.add_member(owner, member, "worker")
                    core.save_member_profile(owner, member, display_name="Synthetic worker",
                                             availability={"days": list(range(7))})
                link_identity(core, issuer=ISSUER, subject=PRO_WORKER_SUBJECT,
                              organization_id=company, membership_id="e2e-worker-self")
                core.create_customer(owner, "e2e-worker-client", "Synthetic customer")
                version = core.publish_workflow(owner, "e2e-worker-flow", 1, {
                    "name": "Synthetic worker flow", "customer_acceptance": False,
                    "stages": [{"id": "stage", "name": "Intake"}],
                    "tasks": [{"id": "inspect", "stage_id": "stage", "name": "Inspect",
                               "skills": [], "checklist": ["inspection"]}]})
                for suffix in ("self", "colleague"):
                    core.create_order(owner, "e2e-worker-client", version, "Synthetic worker order",
                                      order_id=f"e2e-worker-order-{suffix}", key=f"create-{suffix}")

        finally:
            core.close()

        print("SO_MCP_PHASE=SQLITE_SEEDED", flush=True)

        def token(subject, admin=False, audience=PROJECT):
            now = int(time.time())
            claims = {"iss": ISSUER, "sub": subject, "aud": audience, "client_id": CLIENT, "iat": now, "exp": now+600}
            if admin:
                claims[f"urn:zitadel:iam:org:project:{PROJECT}:roles"] = {"serviceops_admin": {EXTERNAL_ORG: "fixture"}}
            return jwt.encode(claims, signer, algorithm="RS256")

        def headers(name):
            return {"Authorization": "Bearer "+token(SUBJECTS[name]), "X-Organization-ID": f"tenant-{name}"}

        def expire(column, company):
            assert column in ("trial_ends_at", "paid_ends_at")
            store = ServiceOpsCore(env["SERVICEOPS_DB_PATH"])
            try:
                store.db.execute(f"UPDATE organization_plans SET {column}=? WHERE organization_id=?",
                                 (int(time.time()), company))
            finally:
                store.close()

        processes = []
        so_log = tmp / 'so-status.log'
        try:
            for mode, source in (("core", core_path), ("so", so_path)):
                with so_log.open("w") as log:
                    p = subprocess.Popen([sys.executable, str(script), mode], cwd=source,
                        env=dict(env, PYTHONPATH=str(source)),
                        stdout=log if mode == "so" else subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL)
                processes.append(p)
                wait_http(p, CORE_URL if mode == "core" else SO_URL, str(cert),
                          "/health" if mode == "core" else "/readyz")
                print(f"SO_MCP_PHASE={mode.upper()}_READY", flush=True)
            worker = subprocess.Popen(
                ["docker", "run", "--rm", "--name", worker_name, "--network", "host",
                 "--mount", f"type=bind,source={cert},target=/tmp/qdip-mcp-cert.pem,readonly",
                 "-e", "SSL_CERT_FILE=/tmp/qdip-mcp-cert.pem",
                 "-e", "QDIP_REMOTE_URL", "-e", "QDIP_REMOTE_API_KEY", worker_image],
                env=dict(env, QDIP_REMOTE_URL="wss://127.0.0.1:18443/api/v1/remote-plugins/connect",
                         QDIP_REMOTE_API_KEY=worker_key),
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            processes.append(worker)
            catalog = db["plugin_publications"]
            catalog_id = remote_catalog_id(ORG, PLUGIN)
            for _ in range(150):
                assert worker.poll() is None
                row = catalog.find_one({"_id": catalog_id})
                if row:
                    break
                time.sleep(.2)
            else:
                raise RuntimeError("Worker registration unavailable")
            if artifact:
                assert row["registration"]["artifact_sha256"] == artifact
            assert row["registration"]["manifest_sha256"] == expected_digest
            assert row["security"]["state"] == "pending_review"
            # Exact synthetic fixture approval, not a bypass of the live admission predicate.
            assert catalog.update_one({"_id": catalog_id, "registration.manifest_sha256": expected_digest},
                {"$set": {"security": {"state": "approved", "approval_source": "trusted_first_party_manual",
                                      "approved_manifest_sha256": expected_digest}}}).matched_count == 1
            print("SO_MCP_PHASE=WORKER_ADMITTED", flush=True)
            metadata_process = subprocess.Popen(
                ["node", "test/e2e-serviceops-customer.mjs", "metadata"],
                cwd=mcp_path, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            processes.append(metadata_process)
            metadata_headers = {"Host": "mcp.qdip.ai"}
            wait_http(metadata_process, METADATA_ORIGIN, str(cert), "/healthz", headers=metadata_headers)
            print("SO_MCP_PHASE=SETUP_METADATA_READY", flush=True)
            with httpx.Client(verify=str(cert), timeout=15, trust_env=False) as http:
                setup_url = SO_URL + "/api/v1/mcp/customer-setup"
                # The actual MCP host guard must still reject an incorrect host.
                assert http.get(METADATA_ORIGIN + "/healthz").status_code == 403

                def check_setup(name):
                    metadata = http.get(METADATA_ORIGIN + MCP_METADATA, headers=metadata_headers)
                    assert metadata.status_code == 200
                    public = metadata.json()
                    assert public["resource"] == MCP_RESOURCE
                    assert public["authorization_servers"] == [ISSUER]
                    assert f"urn:zitadel:iam:org:project:id:{PROJECT}:aud" in public["scopes_supported"]
                    assert f"urn:zitadel:iam:org:project:id:{MCP_PROJECT}:aud" in public["scopes_supported"]
                    response = http.get(setup_url, headers=headers(name))
                    assert response.status_code == 200
                    assert response.headers["Cache-Control"] == "no-store"
                    assert response.json() == {
                        "server_url": MCP_RESOURCE,
                        "client_ids": {"chatgpt": AGENT, "claude": CLAUDE},
                        "scopes": public["scopes_supported"],
                    }

                assert http.get(setup_url, headers=headers("a")).status_code == 403
                foreign = {**headers("a"), "X-Organization-ID": "tenant-b"}
                assert http.get(setup_url, headers=foreign).status_code == 403
                check_setup("b")
                print("SO_MCP_PHASE=SETUP_PUBLIC_PARAMETERS", flush=True)
                def activate(name, enabled):
                    print("SO_MCP_PHASE=ACTIVATION", flush=True)
                    response = http.put(SO_URL+"/api/v1/mcp/customer-connection", headers=headers(name),
                                        json={"enabled": enabled})
                    assert response.status_code == 200 and response.json() == {"enabled": enabled}

                def pay(plan="start"):
                    print("SO_MCP_PHASE=PAID_PLAN", flush=True)
                    response = http.post(SO_URL+"/api/v1/admin/organizations/tenant-a/plan",
                        headers={"Authorization": "Bearer "+token("9999", admin=True)},
                        json={"action": "paid", "plan": plan, "agreement_reference": "synthetic",
                              "paid_ends_on": (datetime.now(plans.TZ).date()+timedelta(days=30)).isoformat()})
                    assert response.status_code == 200 and response.json()["state"] == "paid"

                def check(name, allowed, count=0, audience="both", provider="chatgpt"):
                    print("SO_MCP_PHASE=PROTOCOL_" + ("ALLOW" if allowed else "DENY"), flush=True)
                    subprocess.run(["node", "test/e2e-serviceops-customer.mjs", name,
                        str(int(allowed)), str(count), audience, provider], cwd=mcp_path, env=env, check=True)

                def status_for(name, chatgpt, claude):
                    response = http.get(SO_URL+"/api/v1/mcp/customer-status", headers=headers(name))
                    assert response.status_code == 200
                    clients = response.json()["clients"]
                    for provider, expected in (("chatgpt", chatgpt), ("claude", claude)):
                        proof = clients[provider]
                        assert proof["state"] == expected
                        if expected == "verified":
                            assert int(time.time()) < proof["verified_until"] <= int(time.time()) + 300
                        else:
                            assert proof["verified_until"] is None

                pay()
                check_setup("a")  # Read-only guide is allowed before activation.
                status_for("a", "blocked", "blocked")
                check("a", False)
                activate("a", True)
                activate("b", True)
                status_for("a", "unverified", "unverified")
                status_for("b", "unverified", "unverified")
                check("a", True, 1)
                status_for("a", "verified", "unverified")
                status_for("b", "unverified", "unverified")
                check("a", True, 1, provider="claude")
                status_for("a", "verified", "verified")
                check("b", True, 2)
                status_for("b", "verified", "unverified")
                foreign_headers = {**headers("a"), "X-Organization-ID": "tenant-b"}
                assert http.get(SO_URL+"/api/v1/mcp/customer-status", headers=foreign_headers).status_code == 403
                check("a", False, audience="missing")
                activate("a", False)
                status_for("a", "blocked", "blocked")
                check("a", False)
                activate("a", True)
                status_for("a", "unverified", "unverified")
                expire("paid_ends_at", "tenant-a")
                status_for("a", "blocked", "blocked")
                check("a", False)
                pay()
                status_for("a", "unverified", "unverified")
                check("a", True, 1)
                check("a", True, 1, provider="claude")
                status_for("a", "verified", "verified")
                grants.update_one({"_id": grant}, {"$set": {"status": "revoked"}})
                status_for("a", "blocked", "verified")
                check("a", False, audience="grant-denied")
                grants.update_one({"_id": grant}, {"$set": {"status": "active"}})
                status_for("a", "unverified", "verified")
                # qdip-core #884: a lapsed 30-day grant serves customers only with the
                # platform owner's recorded consent. Real UI endpoint -> Core -> Mongo.
                if "customer_access_until_revoked" in (
                        core_path / "app/api/v1/private_resource_access.py").read_text():
                    # The admin page replaces the company-page endpoint and needs no company.
                    admin_page = (so_path / "serviceops_api/admin_mcp.py").exists()
                    audience = [PROJECT, MCP_PROJECT]
                    connection = SO_URL + ("/api/v1/admin/mcp" if admin_page else "/api/v1/mcp/connection")
                    platform = {"Authorization": "Bearer " + token(OWNER, admin=admin_page, audience=audience),
                                **({} if admin_page else {"X-Organization-ID": "tenant-platform"})}
                    outsiders = [headers("a")] + ([
                        {"Authorization": "Bearer " + token("9999", admin=True, audience=audience)},
                        {"Authorization": "Bearer " + token(OWNER, audience=audience)},
                    ] if admin_page else [{**platform, "X-Organization-ID": "tenant-a"}])
                    bounded = {"action": "grant", "client_id": AGENT}
                    lasting = {**bounded, "customer_access_until_revoked": True}

                    def phase(name):
                        print("SO_MCP_PHASE=CONSENT_" + name, flush=True)

                    def manage(body, status=200, who=platform):
                        assert http.post(connection, headers=who, json=body).status_code == status

                    def lapse(**extra):
                        past = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()
                        assert grants.update_one({"_id": grant},
                            {"$set": {"expires_at": past, **extra}}).matched_count == 1

                    def owner_sees(state):
                        response = http.get(connection, headers=platform)
                        assert response.status_code == 200
                        seen = response.json()
                        assert (seen["clients"]["chatgpt"]["direct"] if admin_page
                                else seen["grants"]["chatgpt"]) == state

                    def companies_get(state):
                        if admin_page:
                            response = http.get(connection, headers=platform)
                            assert response.status_code == 200
                            assert response.json()["clients"]["chatgpt"]["companies"] == state

                    phase("LEGACY_LAPSED")
                    lapse()
                    status_for("a", "blocked", "verified")
                    check("a", False, audience="grant-denied")
                    phase("NOT_PLATFORM_OWNER")
                    before = grants.find_one({"_id": grant})
                    if admin_page and "/api/v1/mcp/connection" not in (so_path / "serviceops_api/mcp_owner.py").read_text():
                        # The removed company-page endpoint must not stay as a second way to change access.
                        old, company = SO_URL + "/api/v1/mcp/connection", {**platform, "X-Organization-ID": "tenant-platform"}
                        assert http.get(old, headers=company).status_code == 404
                        for action in ({"action": "link"}, lasting, {"action": "revoke", "client_id": AGENT}):
                            assert http.post(old, headers=company, json=action).status_code in (404, 405)
                        print("SERVICEOPS_MCP_OLD_OWNER_ENDPOINT_REMOVED=PASS", flush=True)
                    for outsider in outsiders:
                        assert http.get(connection, headers=outsider).status_code == 403
                        manage(lasting, 403, outsider)
                    manage({**bounded, "customer_access_until_revoked": "true"}, 422)
                    assert grants.find_one({"_id": grant}) == before
                    phase("BOUNDED")
                    manage(bounded)
                    assert grants.find_one({"_id": grant})["customer_access_consented_at"] is None
                    owner_sees("active")
                    check("a", True, 1)
                    lapse()
                    status_for("a", "blocked", "verified")
                    check("a", False, audience="grant-denied")
                    phase("UNTIL_REVOKED")
                    manage(lasting)
                    lapse()
                    owner_sees("inactive")  # direct execution still expires
                    companies_get("active")
                    check("a", True, 1)
                    status_for("a", "verified", "verified")
                    check("b", True, 2)
                    phase("MALFORMED")
                    lapse(customer_access_consented_at="not-a-date")
                    status_for("a", "blocked", "verified")
                    phase("REVOKED")
                    manage(lasting)
                    lapse()
                    manage({"action": "revoke", "client_id": AGENT})
                    companies_get("inactive")
                    status_for("a", "blocked", "verified")
                    check("a", False, audience="grant-denied")
                    manage(lasting)
                    status_for("a", "unverified", "verified")
                    print("SERVICEOPS_MCP_CONSENT_E2E=PASS", flush=True)
                else:
                    print("SERVICEOPS_MCP_CONSENT_E2E=NOT_APPLICABLE", flush=True)
                expire("trial_ends_at", "tenant-b")
                status_for("b", "blocked", "blocked")
                check("b", False)
                check("a", True, 1)
                status_for("a", "verified", "verified")
                assert http.get(setup_url, headers=headers("b")).status_code == 403
                metadata_process.terminate()
                metadata_process.wait(timeout=10)
                processes.remove(metadata_process)
                response = http.get(setup_url, headers=headers("a"))
                assert response.status_code == 503
                assert response.json()["detail"] == "MCP_SETUP_METADATA_UNAVAILABLE"
                # Neither preview nor analysis may create an assignment or persisted proposal.
                store = ServiceOpsCore(env["SERVICEOPS_DB_PATH"])
                try:
                    assert store.db.execute("SELECT COUNT(*) FROM assignment_proposals").fetchone()[0] == 0
                    for name in ("a", "b"):
                        from serviceops_core import Actor
                        owner = Actor(f"tenant-{name}", f"owner-{name}")
                        assert all(not order.assignments for order in store.list_orders(owner))
                finally:
                    store.close()
                print("SO_MCP_PHASE=READ_ONLY_KERNEL_PREVIEW", flush=True)
                if os.environ.get("SO_MCP_LIFECYCLE_E2E") == "1":
                    setting = SO_URL + "/api/v1/mcp/customer-management"
                    check("a", False, audience="lifecycle-deny")
                    check("a", False, audience="operations-denied")
                    assert http.put(setting, headers=headers("a"), json={"enabled": True}).status_code == 200
                    check("a", True, audience="lifecycle")
                    persisted = http.get(SO_URL + "/api/v1/orders", headers=headers("a"))
                    assert persisted.status_code == 200
                    created = [order for order in persisted.json() if order["subject"] == "MCP lifecycle fixture"]
                    assert len(created) == 1 and created[0]["state"] == "cancelled"
                    assert len(created[0]["assignments"]) == 1 and created[0]["assignments"][0]["status"] == "ended"
                    clients = http.get(SO_URL + "/api/v1/customers", headers=headers("a"))
                    assert clients.status_code == 200
                    assert len([c for c in clients.json() if c["name"] == "MCP catalog renamed" and c["phone"] == "+48123456789"]) == 1
                    workers = http.get(SO_URL + "/api/v1/members", headers=headers("a"))
                    assert workers.status_code == 200
                    assert len([w for w in workers.json() if w["display_name"] == "MCP worker renamed" and w["role"] == "worker" and w["skills"] == ["field"]]) == 1
                    columns = http.get(SO_URL + "/api/v1/board/columns", headers=headers("a"))
                    assert columns.status_code == 200
                    assert not any(c["name"] == "MCP column renamed" for c in columns.json())
                    print("SO_MCP_CATALOG_PERSISTED=PASS", flush=True)
                    workflows = http.get(SO_URL + "/api/v1/workflows", headers=headers("a"))
                    assert workflows.status_code == 200
                    versions = sorted([w for w in workflows.json() if w["workflow_id"] == "mcp-workflow-fixture"], key=lambda w: w["version"])
                    assert [w["version"] for w in versions] == [1, 2]
                    assert [w["definition"]["name"] for w in versions] == ["MCP workflow fixture", "MCP workflow fixture v2"]
                    print("SO_MCP_WORKFLOW_PERSISTED=PASS", flush=True)
                    check("a", False, audience="revenue-plan-denied")
                    pay("business")
                    check("a", True, audience="revenue")
                    estimates = http.get(SO_URL + "/api/v1/orders/order-a-0/estimates", headers=headers("a"))
                    assert estimates.status_code == 200
                    revisions = estimates.json()
                    assert [e["status"] for e in revisions] == ["superseded", "withdrawn"]
                    assert all(e["total_minor"] == 18452 and e["currency"] == "PLN" for e in revisions)
                    print("SO_MCP_REVENUE_PERSISTED=PASS", flush=True)
                    check("a", False, audience="profit-plan-denied")
                    pay("pro")
                    check("a", True, audience="profit")
                    persisted = http.get(SO_URL + "/api/v1/orders", headers=headers("a"))
                    assert persisted.status_code == 200
                    selected = [o for o in persisted.json() if o["subject"] == "MCP profit fixture"]
                    assert len(selected) == 1 and selected[0]["state"] == "open"
                    assert datetime.fromisoformat(selected[0]["scheduled_at"]) == datetime.fromisoformat(slots[10])
                    print("SO_MCP_PROFIT_PERSISTED=PASS", flush=True)
                    check("a", True, audience="inventory-assets")
                    inventory = http.get(SO_URL + "/api/v1/inventory", headers=headers("a"))
                    assert inventory.status_code == 200
                    stock = next(row for row in inventory.json() if row["sku"] == "MCP-ALT")
                    assert stock["on_hand"] == 10 and stock["reserved"] == 0
                    assets = http.get(SO_URL + "/api/v1/assets", headers=headers("a"))
                    assert assets.status_code == 200
                    asset = next(row for row in assets.json() if row["name"] == "MCP asset renamed")
                    assert asset["revision"] == 2 and asset["customer_id"] == "client-a"
                    orders = http.get(SO_URL + "/api/v1/orders", headers=headers("a"))
                    assert orders.status_code == 200
                    linked = next(row for row in orders.json() if row["subject"] == "MCP inventory asset fixture")
                    assert linked["asset_id"] == asset["id"]
                    print("SO_MCP_INVENTORY_ASSETS_PERSISTED=PASS", flush=True)
                    check("a", True, audience="operations")
                    profile = http.get(SO_URL + "/api/v1/company/profile", headers=headers("a"))
                    assert profile.status_code == 200 and profile.json()["name"] == "MCP operations fixture"
                    print("SO_MCP_OPERATIONS_PERSISTED=PASS", flush=True)
                    check("a", True, audience="smart-di")
                    orders = http.get(SO_URL + "/api/v1/orders", headers=headers("a"))
                    assert orders.status_code == 200
                    recovered = next(o for o in orders.json() if o["subject"] == "MCP recovery fixture")
                    assert len(recovered["assignments"]) == 1
                    assert recovered["assignments"][0]["source"] == "kernel"
                    assert recovered["assignments"][0]["manual_lock"] is True
                    target = next(o for o in orders.json() if o["subject"] == "MCP pricing upsell fixture")
                    estimates = http.get(SO_URL + "/api/v1/orders/" + target["id"] + "/estimates", headers=headers("a"))
                    assert estimates.status_code == 200
                    assert [e["status"] for e in estimates.json()] == ["superseded", "issued"]
                    assert estimates.json()[-1]["net_minor"] == 30000
                    print("SO_MCP_SMART_DI_PERSISTED=PASS", flush=True)
                    assert http.put(setting, headers=headers("a"), json={"enabled": False}).status_code == 200
                    check("a", False, audience="lifecycle-deny")
                    print("SO_MCP_LIFECYCLE_PERSISTED=PASS", flush=True)
                if pro_worker:
                    owner_headers = {"Authorization": "Bearer " + token(PRO_OWNER_SUBJECT),
                                     "X-Organization-ID": "tenant-worker"}
                    now = int(time.time())
                    worker_claims = {"iss": ISSUER, "sub": PRO_WORKER_SUBJECT, "aud": [PROJECT, MCP_PROJECT],
                                     "client_id": AGENT, "iat": now - 2, "exp": now + 600,
                                     "scope": " ".join(["openid", f"urn:zitadel:iam:org:project:id:{MCP_PROJECT}:aud",
                                                        "urn:zitadel:iam:org:projects:roles",
                                                        f"urn:zitadel:iam:org:project:id:{PROJECT}:aud"]),
                                     "token_type": "Bearer"}
                    worker_token = jwt.encode(worker_claims, signer, algorithm="RS256")
                    note = "Перевірив з’єднання. Підтікання немає."
                    import json

                    def owner_api(method, path, data=None, status=200):
                        response = http.request(method, SO_URL + "/api/v1" + path,
                                                headers=owner_headers, json=data)
                        assert response.status_code == status
                        return response.json()

                    def worker_pay(plan):
                        response = http.post(SO_URL + "/api/v1/admin/organizations/tenant-worker/plan",
                            headers={"Authorization": "Bearer " + token("9999", admin=True)},
                            json={"action": "paid", "plan": plan, "agreement_reference": "synthetic-worker",
                                  "paid_ends_on": (datetime.now(plans.TZ).date()+timedelta(days=30)).isoformat()})
                        assert response.status_code == 200 and response.json()["state"] == "paid"

                    def assign(suffix):
                        order_id = f"e2e-worker-order-{suffix}"
                        path = f"/orders/{order_id}"
                        order = owner_api("GET", path)
                        assert len(order["tasks"]) == 1
                        task_id = order["tasks"][0]["id"]
                        order = owner_api("POST", path + "/assign", {"revision": order["revision"],
                            "task_id": task_id, "worker_id": f"e2e-worker-{suffix}", "key": "assign-" + suffix})
                        order = owner_api("POST", path + "/confirm", {"revision": order["revision"],
                            "key": "confirm-" + suffix})
                        assert len(order["assignments"]) == 1
                        assignment = order["assignments"][0]
                        assert assignment["worker_membership_id"] == f"e2e-worker-{suffix}"
                        return {"order_id": order_id, "task_id": task_id,
                                "assignment_id": assignment["id"], "task_revision": order["tasks"][0]["revision"]}

                    consent = "/mcp/worker-access"
                    store = ServiceOpsCore(env["SERVICEOPS_DB_PATH"])
                    try:
                        plans.start_trial(store, "tenant-worker", "fixture", "start")
                    finally:
                        store.close()
                    assert owner_api("PUT", "/mcp/customer-connection", {"enabled": True}) == {"enabled": True}
                    own, other = assign("self"), assign("colleague")
                    worker_env = dict(env, E2E_WORKER_BEARER=worker_token, E2E_WORKER_NOTE=note,
                                      E2E_WORKER_OWN_ASSIGNMENT=json.dumps(own),
                                      E2E_WORKER_OTHER_ASSIGNMENT=json.dumps(other))

                    def worker_probe(mode):
                        print("SO_MCP_PHASE=PRO_WORKER_" + mode.upper().replace("-", "_"), flush=True)
                        subprocess.run(["node", "test/e2e-serviceops-customer.mjs", "pro-worker", mode],
                                       cwd=mcp_path, env=worker_env, check=True)

                    assert owner_api("GET", consent) == {"enabled": False}
                    worker_probe("off")
                    assert owner_api("PUT", consent, {"enabled": True}) == {"enabled": True}
                    worker_probe("trial")
                    started_order = owner_api("GET", f"/orders/{own['order_id']}")
                    assert started_order["tasks"][0]["revision"] == own["task_revision"] + 1
                    own["task_revision"] = started_order["tasks"][0]["revision"]
                    worker_env["E2E_WORKER_OWN_ASSIGNMENT"] = json.dumps(own)
                    expire("trial_ends_at", "tenant-worker")
                    worker_probe("expired-trial")
                    owner_api("PUT", consent, {"enabled": True}, status=403)
                    for plan in ("start", "business"):
                        worker_pay(plan)
                        owner_api("PUT", consent, {"enabled": True}, status=403)
                        worker_probe(plan)
                    worker_pay("pro")
                    assert owner_api("PUT", "/mcp/customer-management", {"enabled": True}) == {"enabled": True}
                    assert owner_api("GET", consent) == {"enabled": False}
                    worker_probe("pro-off")
                    assert owner_api("PUT", consent, {"enabled": True}) == {"enabled": True}
                    worker_probe("pro")
                    history = owner_api("GET", f"/orders/{own['order_id']}/history")
                    submissions = [event for event in history if event["type"] == "task_submission_recorded"]
                    assert len(submissions) == 1 and submissions[0]["actor"] == "e2e-worker-self"
                    assert submissions[0]["payload"]["work_note"] == note
                    assert submissions[0]["payload"]["assignment_id"] == own["assignment_id"]
                    other_history = owner_api("GET", f"/orders/{other['order_id']}/history")
                    assert not any(event["type"] == "task_submission_recorded" for event in other_history)
                    assert owner_api("PUT", consent, {"enabled": False}) == {"enabled": False}
                    worker_probe("revoked")
                    assert owner_api("PUT", consent, {"enabled": True}) == {"enabled": True}
                    expire("paid_ends_at", "tenant-worker")
                    worker_probe("expired-pro")
                    print("SERVICEOPS_PRO_WORKER_MCP_E2E=PASS", flush=True)
                    print("SERVICEOPS_WORKER_LIVE_ZITADEL_AND_MOBILE=NOT_TESTED", flush=True)
                print("SERVICEOPS_MCP_SETUP_E2E=PASS")
                print("SERVICEOPS_MCP_CUSTOMER_E2E=PASS")
        except Exception:
            if so_log.exists():
                statuses = re.findall(r"^SO_MCP_(?:CORE_PRINCIPAL|KERNEL)_HTTP=[1-5][0-9]{2}$", so_log.read_text(), re.MULTILINE)
                for status in statuses[-12:]:
                    print(status, flush=True)
            raise
        finally:
            subprocess.run(["docker", "rm", "-f", worker_name], check=False,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            for p in reversed(processes):
                p.terminate()
                try:
                    p.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
            mongo.drop_database(db.name)
            mongo.close()


if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] == "core":
        run_core()
    elif len(sys.argv) == 2 and sys.argv[1] == "so":
        run_so()
    else:
        try:
            scenario(*(Path(x).resolve() for x in sys.argv[1:]))
        except Exception as exc:
            kind = type(exc).__name__
            if kind not in {"AssertionError", "RuntimeError", "CalledProcessError", "ImportError", "ModuleNotFoundError", "ValueError", "TypeError", "KeyError", "OperationalError", "CoreError", "ConnectError"}:
                kind = "OTHER"
            import traceback
            frames = traceback.extract_tb(exc.__traceback__)
            public_lines = [frame.lineno for frame in frames if Path(frame.filename).resolve() == Path(__file__).resolve()]
            if public_lines:
                print("SO_MCP_PUBLIC_TEST_LINE=" + str(public_lines[-1]), flush=True)
            print("SO_MCP_ERROR_CLASS=" + kind, flush=True)
            raise
