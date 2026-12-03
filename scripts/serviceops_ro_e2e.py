"""Real HTTP/SQLite → TLS edge → Core SDK03/Mongo → RO/OSRM.

Uses only invented tenants, synthetic identity-provider JWKS, public fixture
coordinates, and a disposable Docker network on the existing E2E runner.
Both coordinate and field-service.v1 proposals exercise the actual SO caller
through the same TLS edge and ingress, with Warsaw and Krakow road graphs. No production credentials.
"""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import secrets
import sqlite3
import json
import subprocess
import sys
import tempfile
import time
import traceback

import httpx
import jwt
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from pymongo import MongoClient
from pymongo.errors import PyMongoError

ISSUER = "https://identity.example.invalid"
PROJECT = "202"
ORG_A = "aaaa0000-aaaa-4000-8000-aaaaaaaaaaaa"
ORG_B = "bbbb0000-bbbb-4000-8000-bbbbbbbbbbbb"
COORD = "route-optimizer.customer-coordinate-vrp.v1"
ADDRESS = "route-optimizer.customer-address-vrp.v1"
EDGE = "https://127.0.0.1:18443"
MCP_ROUTE_E2E = os.environ.get("SO_MCP_ROUTE_E2E") == "1"
MCP_MANAGEMENT_E2E = os.environ.get("SO_MCP_MANAGEMENT_E2E") == "1"
SO = ("https" if MCP_ROUTE_E2E else "http") + "://127.0.0.1:18444"
MCP_PROJECT, MCP_AGENT = "100", "123456"
MCP_SUBJECTS = {"a": "9001", "b": "9002"}
MCP_RESOURCE = "https://mcp.qdip.ai/mcp"
CORE = "https://127.0.0.1:18445"
PROVISION = "/api/v1/private-resource-access/applications/serviceops/ro-credential"
PROVISION_CAP = "serviceops.ro.connection.v1"
MONGO = "mongodb://127.0.0.1:27019/qdip_ro_so_e2e"
NETWORK = "qdip-ro-so-e2e"
POLAND_CONSOLIDATED = os.environ.get("RO_POLAND_CONSOLIDATED") == "1"
POLAND_ONLY = os.environ.get("RO_POLAND_ONLY") == "1"
CONTAINERS = ("qdip-ro-edge-test", "qdip-ro-ingress-test", "qdip-ro-worker-test",
              "qdip-ro-osrm-test", "qdip-ro-mongo-test", "qdip-ro-provisioner-test", "qdip-ro-osrm-krakow-test", "qdip-ro-geocoder-test", "qdip-ro-osrm-poland-test")
DEPOT = {"latitude": 52.2297, "longitude": 21.0122}
STOP = {"latitude": 52.2301, "longitude": 21.0124}
KRAKOW_DEPOT = {"latitude": 50.0647, "longitude": 19.9450}
KRAKOW_STOP = {"latitude": 50.0657, "longitude": 19.9460}


def docker(*args: str) -> None:
    subprocess.run(["docker", *args], check=True)


def start(name: str, alias: str, image: str, options: list[str] | None = None,
          env: dict[str, str] | None = None, command: list[str] | None = None) -> None:
    flags = [value for key, val in (env or {}).items() for value in ("-e", key + "=" + val)]
    docker("run", "-d", "--name", name, "--network", NETWORK, "--network-alias", alias,
           *(options or []), *flags, image, *(command or []))


def wait_container_http(name: str, url: str) -> None:
    command = ["docker", "exec", name, "python", "-c",
               "import urllib.request; urllib.request.urlopen(" + repr(url) + ", timeout=2).read()"]
    for _ in range(90):
        if subprocess.run(command, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL).returncode == 0:
            return
        time.sleep(1)
    raise RuntimeError("private service not ready")


def wait_http(client: httpx.Client, url: str, process=None) -> None:
    for _ in range(100):
        if process is not None and process.poll() is not None:
            print(f"SO_RO_CHILD_EXIT={process.returncode}", flush=True)
            raise RuntimeError("ServiceOps exited")
        try:
            if client.get(url, timeout=1).status_code == 200:
                return
        except httpx.HTTPError:
            pass
        time.sleep(.2)
    raise RuntimeError("HTTP readiness timeout")


def run_so() -> None:
    phase = "APP_IMPORT"
    print("SO_RO_CHILD_PHASE=" + phase, flush=True)
    try:
        import uvicorn
        from types import SimpleNamespace
        from serviceops_api import auth
        from serviceops_api.app import app

        phase = "JWT_FIXTURE"
        print("SO_RO_CHILD_PHASE=" + phase, flush=True)
        public = serialization.load_pem_public_key(Path(os.environ["E2E_JWT_PUBLIC"]).read_bytes())
        # Only the provider JWKS is synthetic; signature/claims/membership remain real.
        auth._keys = lambda issuer: SimpleNamespace(
            get_signing_key_from_jwt=lambda token: SimpleNamespace(key=public))
        phase = "UVICORN"
        print("SO_RO_CHILD_PHASE=" + phase, flush=True)
        tls = {"ssl_certfile": os.environ["E2E_CERT"], "ssl_keyfile": os.environ["E2E_TLS_KEY"]} if MCP_ROUTE_E2E else {}
        uvicorn.run(app, host="127.0.0.1", port=18444, lifespan="off", access_log=False, **tls)
        print("SO_RO_CHILD_PHASE=UVICORN_RETURNED", flush=True)
    except BaseException as exc:
        # Raw exception/traceback remains in the ephemeral private log.
        print("SO_RO_CHILD_ERROR_CLASS=" + type(exc).__name__, flush=True)
        if isinstance(exc, ModuleNotFoundError):
            module = (exc.name or "").split(".")[0]
            known = {"serviceops_api", "serviceops_core", "uvicorn", "httpx", "jwt",
                     "fastapi", "pydantic", "PIL", "reportlab", "qrcode", "cryptography"}
            print("SO_RO_CHILD_MISSING=" + (module if module in known else "OTHER"), flush=True)
        raise


def run_core_mcp() -> None:
    """Actual Core routes; substitute only the identity provider responses."""
    from urllib.parse import parse_qs
    import uvicorn
    from app.api.v1 import private_resource_access as access
    from app.core.tenant import application_ownership as ownership
    from app.main import app
    from app.ops.zitadel_application_ownership import VerifiedApplicationOwner
    from app.ops.zitadel_user_introspection import verify_zitadel_subject

    async def verify_owner(**kwargs):
        assert kwargs == dict(issuer=ISSUER, organization_id="101", application_id="303", owner_subject="404")
        return VerifiedApplicationOwner(issuer=ISSUER, organization_id="101",
            application_id="303", project_id=PROJECT, owner_subject="404", oidc_client_id="fixture-client")

    def identity_provider(request):
        token = parse_qs(request.content.decode()).get("token", [""])[0]
        subject = next((value for name, value in MCP_SUBJECTS.items() if token == f"fixture-customer-{name}-token"), None)
        now = int(time.time())
        return httpx.Response(200, json={"active": bool(subject), "sub": subject,
            "iss": ISSUER, "aud": [PROJECT, MCP_PROJECT], "client_id": MCP_AGENT,
            "token_type": "Bearer", "iat": now-10, "exp": now+600, "scope": "openid"})

    async def verify(token, **kwargs):
        return await verify_zitadel_subject(token, **kwargs, transport=httpx.MockTransport(identity_provider))

    ownership.verify_application_owner = verify_owner
    access.verify_zitadel_subject = verify
    uvicorn.run(app, host="0.0.0.0", port=8000, lifespan="off", access_log=False,
                ssl_certfile="/test-certs/cert.pem", ssl_keyfile="/test-certs/tls.key")


def seed_so(path: Path) -> None:
    from serviceops_api import plans
    from serviceops_api.auth import link_identity
    from serviceops_core import ServiceOpsCore

    core = ServiceOpsCore(str(path))
    try:
        for name in ("a", "b"):
            company = f"tenant-{name}"
            owner = core.bootstrap(company, f"owner-{name}")
            link_identity(core, issuer=ISSUER, subject=MCP_SUBJECTS[name] if MCP_ROUTE_E2E else f"subject-{name}",
                          organization_id=company, membership_id=f"owner-{name}")
            core.add_member(owner, f"operator-{name}", "operator")
            link_identity(core, issuer=ISSUER, subject=f"operator-subject-{name}",
                          organization_id=company, membership_id=f"operator-{name}")
            core.add_member(owner, f"worker-{name}", "worker", ["field"])
            core.save_member_profile(owner, f"worker-{name}", display_name="Synthetic worker",
                                     skills=["field"], availability={"days": [1]})
            core.create_customer(owner, f"client-{name}", "Synthetic customer")
            workflow = core.publish_workflow(owner, f"workflow-{name}", 1, {
                "name": "Synthetic workflow", "customer_acceptance": False,
                "stages": [{"id": "stage", "name": "Stage"}],
                "tasks": [{"id": "task", "stage_id": "stage", "name": "Task", "skills": ["field"], "planned_minutes": 60}],
            })
            order = core.create_order(owner, f"client-{name}", workflow, "Synthetic order",
                                      order_id=f"order-{name}", key=f"order-{name}")
            core.update_order(owner, order.id, order.revision, subject=order.subject,
                              context=dict(STOP if name == "a" else KRAKOW_STOP), scheduled_at=None, due_at=None,
                              key=f"coordinates-{name}")
            fixed = core.create_order(owner, f"client-{name}", workflow, "Synthetic fixed job",
                                      order_id=f"fixed-{name}", key=f"fixed-{name}")
            fixed = core.update_order(owner, fixed.id, fixed.revision, subject=fixed.subject,
                                      context=dict(STOP if name == "a" else KRAKOW_STOP), scheduled_at="2026-12-01T11:00:00+01:00",
                                      due_at="2026-12-01T12:00:00+01:00", key=f"fixed-time-{name}")
            core.confirm_order(owner, fixed.id, fixed.revision, key=f"fixed-confirm-{name}")
            plans.start_trial(core, company, "fixture", "business")
    finally:
        core.close()


def assert_result(result: dict) -> None:
    assert result["status"] == "FEASIBLE"
    assert result["distance_basis"] == "OSRM_DRIVING_STREET_NETWORK"
    assert result["solution_quality"] == "HEURISTIC_NOT_PROVEN_OPTIMAL"
    assert result["caller_business_data_used"] is True
    assert result["deliveries_requested"] == result["deliveries_assigned"] == 1
    assert result["unassigned_stop_ids"] == []
    assert len(result["routes"]) == 1 and len(result["routes"][0]["stops"]) == 1
    assert len(result["graph_id"].rsplit("/", 1)[-1]) == 64
    if POLAND_CONSOLIDATED:
        assert result["graph_id"].startswith("osrm-private/poland/mld/")


def create_identity_fixture(temp: Path):
    cert, tls_key, jwt_public = (temp / n for n in ("cert.pem", "tls.key", "jwt.pem"))
    subprocess.run(["openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048",
                    "-keyout", str(tls_key), "-out", str(cert), "-days", "1",
                    "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
                    "-addext", "basicConstraints=critical,CA:TRUE"], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    signer = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwt_public.write_bytes(signer.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    return cert, tls_key, jwt_public, signer


def start_serviceops(temp: Path, cert: Path, jwt_public: Path, provisioner=None, fernet_key=None, assignment_key=None):
    db_path = temp / "serviceops.sqlite"
    print("SO_RO_PHASE=SEED_SO", flush=True)
    seed_so(db_path)
    print("SO_RO_PHASE=SO_SEEDED", flush=True)
    env = dict(os.environ, E2E_JWT_PUBLIC=str(jwt_public), SERVICEOPS_DB_PATH=str(db_path),
               SERVICEOPS_OIDC_ISSUER=ISSUER, SERVICEOPS_OIDC_AUDIENCE=PROJECT,
               SERVICEOPS_OIDC_CLIENT_ID="fixture-client", SERVICEOPS_RO_BASE_URL=EDGE,
               SERVICEOPS_SECRET_KEY=fernet_key or Fernet.generate_key().decode(), SSL_CERT_FILE=str(cert),
               NO_PROXY="127.0.0.1,localhost")
    if provisioner is not None:
        env.update(SERVICEOPS_QDIP_GATEWAY_URL=CORE, SERVICEOPS_RO_PROVISIONER_KEY=provisioner)
    if MCP_ROUTE_E2E:
        env.update(E2E_CERT=str(cert), E2E_TLS_KEY=str(cert.parent / "tls.key"))
        if assignment_key:
            env.update(SERVICEOPS_QDIP_CALLER_KEY=assignment_key,
                       SERVICEOPS_MCP_CHATGPT_CLIENT_ID=MCP_AGENT, SERVICEOPS_MCP_CORE_AUDIENCE=PROJECT)
    return subprocess.Popen([sys.executable, str(Path(__file__).resolve()), "--serve-so"], env=env)


def stop_serviceops(process) -> None:
    process.terminate()
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def check_serviceops_startup() -> None:
    # Same installed SO distribution, fixtures, env and child command as the full test.
    assert os.environ.get("GITHUB_ACTIONS") == "true"
    with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as folder:
        temp = Path(folder).resolve()
        cert, _, public, _ = create_identity_fixture(temp)
        process = start_serviceops(temp, cert, public)
        try:
            with httpx.Client(verify=str(cert), trust_env=False, timeout=1) as client:
                wait_http(client, SO + "/health", process)
                wait_http(client, SO + "/readyz", process)
            print("SO_RO_STARTUP=PASS", flush=True)
        finally:
            stop_serviceops(process)


def provision_server_key(backend: Path, cert: Path, platform: str, db) -> str:
    """Actual operator + Core HTTPS; Railway provider boundary is synthetic."""
    sys.path.insert(0, str(backend))
    from scripts import plugin_provision_once as op
    from scripts.provision_remote_credentials import Core, ProvisioningError
    from scripts.sdk_credential_reconciler import RailwayOps

    project, env, service, worker = (
        "00000000-0000-4000-8000-00000000000" + n for n in ("1", "2", "3", "4")
    )

    def trace_http(operation, call):
        print("SO_RO_BOOTSTRAP_PHASE=" + operation, flush=True)
        try:
            return call()
        except ProvisioningError as exc:
            status = re.search(r"HTTP ([1-5][0-9]{2})", str(exc))
            print("SO_RO_BOOTSTRAP_HTTP=" + (status.group(1) if status else "UNKNOWN"), flush=True)
            raise

    class ObservedCore(Core):
        def call(self, path, body=None):
            if path == "organizations":
                label = "ORG"
            elif path.endswith("/sdk-credential-reconciliation-lease"):
                label = "LEASE_" + {"acquire": "ACQUIRE", "assert": "ASSERT", "release": "RELEASE"}[body["action"]]
            elif path.endswith("/revoke"):
                label = "REVOKE"
            elif path.endswith("/keys"):
                label = "ISSUE" if body is not None else "LIST"
            else:
                raise AssertionError("Unexpected Core operation")
            return trace_http(label, lambda: super(ObservedCore, self).call(path, body))

    actual_probe = op._post_json

    def observed_probe(url, headers, body):
        return trace_http("AUTH_PROBE", lambda: actual_probe(url, headers, body))

    class FixtureRailway(RailwayOps):
        def __init__(self):
            super().__init__("synthetic-fixture", project, env)
            self.pending = None
            self.values = {}
            self.commits = 0

        def query(self, document, variables=None):
            if "projectToken" in document:
                return {"projectToken": {"projectId": project, "environmentId": env}}
            if "project(id:" in document:
                assert variables == {"id": project}
                return {"project": {"id": project,
                    "environments": {"edges": [{"node": {"id": env, "name": "development"}}]},
                    "services": {"edges": [
                        {"node": {"id": service, "name": "serviceops"}},
                        {"node": {"id": worker, "name": "serviceops-worker"}},
                    ]}}}
            if "environmentStagedChanges(" in document:
                return {"environmentStagedChanges": None}
            if "environmentStageChanges(" in document:
                assert variables["e"] == env and variables["merge"] is False
                patch = variables["input"]["services"]
                assert set(patch) == {service}
                self.pending = patch[service]["variables"]
                assert set(self.pending) == {op.SO_RO_VARIABLE, op.SO_RO_VARIABLE + "_ID"}
                assert self.pending[op.SO_RO_VARIABLE]["isSealed"] is True
                assert self.pending[op.SO_RO_VARIABLE + "_ID"]["isSealed"] is False
                return {"environmentStageChanges": {"id": "fixture-patch"}}
            if "environmentPatchCommitStaged(" in document:
                assert self.pending is not None and variables["e"] == env
                self.values, self.pending = self.pending, None
                self.commits += 1
                return {"environmentPatchCommitStaged": True}
            assert variables == {"p": project, "e": env, "s": service}
            return {
                "environment": {"variables": {"edges": [
                    {"node": {"name": name, "serviceId": service, "isSealed": item["isSealed"]}}
                    for name, item in self.values.items()
                ]}},
                "variables": {name: item["value"] for name, item in self.values.items()
                              if not item["isSealed"]},
            }

    spec = op.load_spec(json.dumps({
        "environment": "production",
        "core": {"origin": CORE, "org_id": ORG_A, "zitadel_org_id": "101",
                 "project_id": "00000000-0000-4000-8000-000000000005",
                 "environment_id": "00000000-0000-4000-8000-000000000006",
                 "service_id": "00000000-0000-4000-8000-000000000007",
                 "service_name": "core", "operator_service_id": "00000000-0000-4000-8000-000000000008"},
        "target": {"project_id": project, "environment_id": env,
                   "environment_name": "development", "service_id": worker,
                   "service_name": "serviceops-worker", "token_env": "OPS_RAILWAY_PROJECT_TOKEN",
                   "caller_service_id": service, "caller_service_name": "serviceops"},
        "plugin": {"id": "qdip-serviceops", "version": "1", "capabilities": {"serviceops.assignment.propose": "1"}},
        "credentials": [
            {"name": "fixture/worker", "scopes": ["plugins:register"], "capabilities": ["serviceops.assignment.propose"],
             "variable": "WORKER_KEY"},
            {"name": "fixture/caller", "scopes": ["plugins:read", "plugins:execute"],
             "capabilities": ["serviceops.assignment.propose"], "variable": "CALLER_KEY", "service": "caller"},
        ],
        "key_ttl_days": 30, "application": None, "actor": "fixture",
        "review_reference": "qdip-ai/qdip-core/pull/833",
    }))
    rail, core = FixtureRailway(), ObservedCore(CORE, platform)
    old_ca = os.environ.get("SSL_CERT_FILE")
    os.environ["SSL_CERT_FILE"] = str(cert)
    try:
        op.verified_org(core, spec)
        target = op.serviceops_ro_target(spec)
        assert target["service_id"] == service and "caller_service_id" not in target
        rail.validate_scope(target["environment_name"], target["service_id"], None,
                            worker_service_name=target["service_name"])
        op._post_json = observed_probe
        op.issue_serviceops_ro_provisioner(core, rail, spec)
        op.issue_serviceops_ro_provisioner(core, rail, spec)
    except ProvisioningError as exc:
        # Fixed categories only; neither exception text nor response body is emitted.
        message = str(exc)
        categories = {
            "QDIP did not attest exact scoped key policy": "POLICY_ATTESTATION",
            "Core did not attest credential reconciliation lease": "LEASE_ATTESTATION",
            "Core did not issue a complete credential": "ISSUE_RESPONSE",
            "RO_PROVISIONER_AUTH_UNVERIFIED": "AUTH_RESPONSE",
            "RO_PROVISIONER_DELIVERY_AMBIGUOUS": "AMBIGUOUS",
            "Sealed credential": "SEALED_METADATA",
            "Railway sealed delivery": "SEALED_DELIVERY",
            "Remote credential operation failed": "HTTP_OPERATION",
        }
        code = next((value for prefix, value in categories.items() if message.startswith(prefix)), "OTHER")
        print("SO_RO_BOOTSTRAP_ERROR=" + code, flush=True)
        raise
    finally:
        op._post_json = actual_probe
        if old_ca is None:
            os.environ.pop("SSL_CERT_FILE", None)
        else:
            os.environ["SSL_CERT_FILE"] = old_ca
    assert rail.commits == 1
    secret = rail.values[op.SO_RO_VARIABLE]["value"]
    key_id = rail.values[op.SO_RO_VARIABLE + "_ID"]["value"]
    record = db.org_api_keys.find_one({"id": key_id})
    assert record["key_hash"] == hashlib.sha256(secret.encode()).hexdigest()
    assert record["org_id"] == ORG_A and record["scopes"] == ["plugins:read"]
    assert record["allowed_capabilities"] == [PROVISION_CAP] and record["plugin_id"] == "qdip-serviceops"
    assert record["expires_at"] is not None
    assert db.org_api_keys.count_documents({"allowed_capabilities": PROVISION_CAP}) == 1
    assert db.organizations.count_documents({}) == 2
    assert db.sdk_credential_reconcile_locks.count_documents({}) == 0
    print("SO_RO_OPERATOR_BOOTSTRAP=PASS", flush=True)
    return secret


def geocoder_fixture(path: Path) -> None:
    # Real SQLite lookup and real provider implementation; fixture addresses
    # are invented and coordinates are known public road-network points.
    with sqlite3.connect(path) as db:
        db.execute("""CREATE TABLE points (city TEXT, street TEXT, house TEXT,
            lat REAL, lon REAL, PRIMARY KEY (city,street,house,lat,lon))""")
        db.execute("""CREATE TABLE poland_points (locality TEXT, street TEXT, house TEXT,
            postcode TEXT, lat REAL, lon REAL, PRIMARY KEY (locality,street,house,postcode,lat,lon))""")
        db.executemany("INSERT INTO poland_points VALUES (?,?,?,?,?,?)", [
            ("warszawa", "testowa", "1", "", DEPOT["latitude"], DEPOT["longitude"]),
            ("krakow", "testowa", "1", "", KRAKOW_DEPOT["latitude"], KRAKOW_DEPOT["longitude"]),
            ("gdansk", "testowa", "1", "", 54.3520, 18.6466),
            ("nowa wies", "", "7", "32-001", KRAKOW_DEPOT["latitude"], KRAKOW_DEPOT["longitude"]),
            ("nowa wies", "", "7", "11-001", DEPOT["latitude"], DEPOT["longitude"]),
        ])
        for city, depot in (("warsaw", DEPOT), ("krakow", KRAKOW_DEPOT)):
            lat, lon = depot["latitude"], depot["longitude"]
            db.executemany("INSERT INTO points VALUES (?,?,?,?,?)", [
                (city, "testowa", "1", lat, lon),
                (city, "ambiguous", "2", lat, lon),
                (city, "ambiguous", "2", lat + 0.01, lon),
            ])
        if POLAND_ONLY:
            # Exercise the actual readiness endpoint's index-size contract.
            # Synthetic lookup rows are intentionally distinct from test addresses.
            for city, lat, lon in (("warsaw", 52.22, 21.01), ("krakow", 50.06, 19.94),
                                   ("kyiv", 50.45, 30.52), ("berlin", 52.52, 13.40)):
                db.executemany("INSERT INTO points VALUES (?,?,?,?,?)",
                               [(city, "readiness fixture", str(i), lat, lon) for i in range(100)])
            db.executemany("INSERT INTO poland_points VALUES (?,?,?,?,?,?)",
                           [("gdansk", "readiness fixture", str(i), "", 54.35, 18.65) for i in range(100)])
    path.chmod(0o644)


def scenario(ro: Path, temp: Path, backend: Path, *, bootstrap_only=False) -> None:
    cert, tls_key, jwt_public, signer = create_identity_fixture(temp)
    # Railway terminates TLS at the edge; test TLS locally without changing proxy locations.
    template = (ro / "apps/demo/nginx.conf.template").read_text()
    assert template.count("listen ${PORT};") == 1
    template = template.replace("listen ${PORT};", "listen ${PORT} ssl;\n"
                                "  ssl_certificate /test-certs/cert.pem;\n"
                                "  ssl_certificate_key /test-certs/tls.key;")
    template = template.replace("listen [::]:${PORT};", "listen [::]:${PORT} ssl;")
    overlay = temp / "default.conf.template"
    overlay.write_text(template)
    keys = {label: secrets.token_hex(32) for label in ("wrong", "platform", "assignment", "coordinate_only")}
    signing, attestation = secrets.token_hex(32), secrets.token_hex(32)
    print("SO_RO_PHASE=NETWORK", flush=True)
    docker("network", "create", NETWORK)
    start(CONTAINERS[4], "ro-mongo", "mongo:8.0", ["-p", "127.0.0.1:27019:27017"])
    mongo = MongoClient(MONGO, serverSelectionTimeoutMS=1000)
    for _ in range(60):
        try:
            mongo.admin.command("ping")
            break
        except PyMongoError:
            time.sleep(1)
    else:
        raise RuntimeError("Mongo not ready")
    db = mongo.get_default_database()
    assert not db.list_collection_names()
    created_at = datetime.now(timezone.utc).isoformat()
    db.organizations.insert_many([
        {"id": ORG_A, "name": "Synthetic app owner", "status": "active", "identity_provider": "zitadel",
         "zitadel_issuer": ISSUER, "zitadel_organization_id": "101", "created_at": created_at,
         "ownership_verified_at": created_at},
        {"id": ORG_B, "name": "Synthetic unrelated owner", "status": "active", "created_at": created_at},
    ])
    db.sdk_application_owners.insert_one({
        "organization_id": ORG_A, "plugin_id": "qdip-serviceops", "status": "active",
        "zitadel_issuer": ISSUER, "zitadel_organization_id": "101",
        "zitadel_application_id": "303", "zitadel_project_id": PROJECT,
        "owner_subject": "404", "oidc_client_id": "fixture-client",
    })
    for name, org, plugin, cap, scopes in (
        ("wrong", ORG_B, "route-optimizer", ADDRESS, ["plugins:execute"]),
        ("coordinate_only", ORG_B, "route-optimizer", COORD, ["plugins:execute"]),
        ("assignment", ORG_A, "qdip-serviceops", "serviceops.assignment.propose", ["plugins:read", "plugins:execute"]),
    ):
        db.org_api_keys.insert_one({
            "id": "fixture-" + name, "org_id": org, "key_hash": hashlib.sha256(
                keys[name].encode()).hexdigest(), "revoked_at": None, "scopes": scopes,
            "plugin_id": plugin, "allowed_capabilities": [cap],
            "name": "fixture-" + name, "key_prefix": keys[name][:12],
            "environment": "production", "created_at": created_at,
            "created_by": "fixture", "expires_at": None, "last_used_at": None,
        })
    # Actual Core API router/middleware; only synthetic identity provider for MCP.
    core_options = ["-p", "127.0.0.1:18445:8000", "-v", str(cert) + ":/test-certs/cert.pem:ro",
                    "-v", str(tls_key) + ":/test-certs/tls.key:ro"]
    core_env = {"API_KEY": keys["platform"], "MONGODB_URL": "mongodb://ro-mongo:27017/qdip_ro_so_e2e",
                "DIP_RATE_LIMIT_WRITE": "300", "DIP_RATE_LIMIT_READ": "300"}
    core_command = ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000",
                    "--lifespan", "off", "--no-access-log", "--ssl-certfile", "/test-certs/cert.pem",
                    "--ssl-keyfile", "/test-certs/tls.key"]
    if MCP_ROUTE_E2E and not bootstrap_only:
        db.sdk_application_delegations.insert_one({
            "organization_id": ORG_A, "plugin_id": "qdip-serviceops", "agent_client_id": MCP_AGENT,
            "issuer": ISSUER, "owner_subject": "404", "application_id": "303",
            "owner_client_id": "fixture-client", "status": "active",
            "expires_at": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
            "capabilities": [{"capability_id": "serviceops.assignment.propose", "capability_version": "1"}]})
        core_options += ["-v", str(Path(__file__).resolve()) + ":/test-suite/serviceops_ro_e2e.py:ro"]
        core_env.update(PYTHONPATH="/app", ZITADEL_ISSUER=ISSUER, ZITADEL_PROJECT_ID=MCP_PROJECT,
                        ZITADEL_INTROSPECTION_CLIENT_ID="fixture", ZITADEL_INTROSPECTION_CLIENT_SECRET="fixture",
                        ZITADEL_PRIVATE_RESOURCE_ALLOWED_CLIENT_IDS="fixture-client")
        core_command = ["python", "/test-suite/serviceops_ro_e2e.py", "--serve-core-mcp"]
    start(CONTAINERS[5], "ro-provisioner", "qdip-ro-provisioner-e2e",
          core_options, core_env, command=core_command)
    with httpx.Client(verify=str(cert), trust_env=False, timeout=1) as client:
        for _ in range(90):
            try:
                if client.get(CORE + "/health").status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            time.sleep(1)
        else:
            raise RuntimeError("Core HTTPS not ready")
    keys["provisioner"] = provision_server_key(backend, cert, keys["platform"], db)
    if bootstrap_only:
        mongo.close()
        return
    print("SO_RO_PHASE=MONGO_SEEDED", flush=True)
    city_providers = {}
    if not POLAND_CONSOLIDATED:
        start(CONTAINERS[3], "ro-osrm", "qdip-ro-osrm-e2e", env={
            "QDIP_ROUTE_OSRM_GRAPH_ATTESTATION_TOKEN": attestation})
        start(CONTAINERS[6], "ro-osrm-krakow", "qdip-ro-osrm-krakow-e2e", env={
            "QDIP_ROUTE_OSRM_GRAPH_ATTESTATION_TOKEN": attestation})
        city_providers = {
            "QDIP_ROUTE_OSRM_WARSAW": "http://ro-osrm:5000",
            "QDIP_ROUTE_OSRM_KRAKOW": "http://ro-osrm-krakow:5000",
        }
    start(CONTAINERS[8], "ro-osrm-poland", "qdip-ro-osrm-poland-e2e", env={
        "QDIP_ROUTE_OSRM_GRAPH_ATTESTATION_TOKEN": attestation})
    fixture_db = temp / "geocoder.sqlite"
    geocoder_fixture(fixture_db)
    geocoder_token = secrets.token_hex(32)
    start(CONTAINERS[7], "ro-geocoder.railway.internal", "qdip-ro-worker-e2e", [
        "-v", str(ro / "src/qdip_route_optimizer/geocoder") + ":/app/qdip_route_optimizer/geocoder:ro",
        "-v", str(fixture_db) + ":/data/addresses.sqlite:ro",
    ], {"ROUTE_GEOCODER_TOKEN": geocoder_token, "ROUTE_GEOCODER_DB": "/data/addresses.sqlite",
        "ROUTE_GEOCODER_REQUIRE_POLAND": "true" if POLAND_ONLY else "false"},
        ["uvicorn", "qdip_route_optimizer.geocoder.api:app", "--host", "0.0.0.0",
         "--port", "8080", "--no-access-log"])
    wait_container_http(CONTAINERS[7], "http://127.0.0.1:8080/health")
    start(CONTAINERS[2], "ro-worker", "qdip-ro-worker-e2e", env={
        "QDIP_ROUTE_GEOCODER_URL": "http://ro-geocoder.railway.internal:8080",
        "QDIP_ROUTE_GEOCODER_TOKEN": geocoder_token,
        "QDIP_RO_PRIVATE_HMAC_SECRET": signing,
        **city_providers,
        "QDIP_ROUTE_OSRM_POLAND": "http://ro-osrm-poland:5000",
        "QDIP_ROUTE_OSRM_GRAPH_ATTESTATION_TOKEN": attestation})
    wait_container_http(CONTAINERS[2], "http://127.0.0.1:8080/health/ready")
    warsaw_provider = "ro-osrm-poland" if POLAND_CONSOLIDATED else "ro-osrm"
    krakow_provider = "ro-osrm-poland" if POLAND_CONSOLIDATED else "ro-osrm-krakow"
    wait_container_http(CONTAINERS[2], f"http://{warsaw_provider}:5000/nearest/v1/driving/21.0122,52.2297")
    wait_container_http(CONTAINERS[2], f"http://{krakow_provider}:5000/nearest/v1/driving/19.9450,50.0647")
    wait_container_http(CONTAINERS[2], "http://ro-osrm-poland:5000/nearest/v1/driving/18.6466,54.3520")
    if POLAND_ONLY:
        wait_container_http(CONTAINERS[2], "http://127.0.0.1:8080/health/providers")
        subprocess.run(["docker", "exec", CONTAINERS[2], "python", "-c",
                        "import json,urllib.request; assert json.load(urllib.request.urlopen('http://127.0.0.1:8080/health/providers',timeout=12)) == {'status':'ready','road_graphs':1,'geocoder':'ready'}"],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    print("SO_RO_PHASE=ROAD_READY", flush=True)
    start(CONTAINERS[1], "ro-sdk-ingress.railway.internal", "qdip-ro-ingress-e2e", env={
        "API_KEY": keys["platform"], "MONGODB_URL": "mongodb://ro-mongo:27017/qdip_ro_so_e2e",
        "ROUTE_CUSTOMER_API_ENABLED": "true", "ROUTE_CUSTOMER_ADDRESS_API_ENABLED": "true",
        "ROUTE_CUSTOMER_WORKER_ENABLED": "true", "ROUTE_CUSTOMER_WORKER_URL": "http://ro-worker:8080",
        "ROUTE_CUSTOMER_WORKER_SECRET": signing, "ROUTE_CUSTOMER_PREAUTH_REQUESTS_PER_MINUTE": "100",
        "ROUTE_CUSTOMER_REQUIRED_ROAD_GRAPHS": "1" if POLAND_ONLY else "3",
        "DIP_RATE_LIMIT_WRITE": "300", "DIP_RATE_LIMIT_READ": "300"})
    wait_container_http(CONTAINERS[1], "http://127.0.0.1:8000/health")
    if POLAND_ONLY:
        wait_container_http(CONTAINERS[1], "http://127.0.0.1:8000/health/ready")
        print("SO_RO_POLAND_ONLY_READY=PASS", flush=True)
    print("SO_RO_PHASE=INGRESS_LIVE", flush=True)
    start(CONTAINERS[0], "ro-edge", "qdip-ro-edge-e2e", [
        "-p", "127.0.0.1:18443:8080",
        "-v", str(overlay) + ":/etc/nginx/templates/default.conf.template:ro",
        "-v", str(cert) + ":/test-certs/cert.pem:ro",
        "-v", str(tls_key) + ":/test-certs/tls.key:ro",
    ], {"PORT": "8080", "RO_SDK03_PROXY_ENABLED": "true"})
    fernet_key = Fernet.generate_key().decode()
    process = start_serviceops(temp, cert, jwt_public, keys["provisioner"], fernet_key, keys["assignment"])
    try:
        def headers(name, *, operator=False, org=None):
            now = int(time.time())
            subject = f"operator-subject-{name}" if operator else (MCP_SUBJECTS[name] if MCP_ROUTE_E2E else f"subject-{name}")
            claims = {"iss": ISSUER, "sub": subject, "aud": PROJECT,
                      "client_id": "fixture-client", "iat": now, "exp": now+600}
            return {"Authorization": "Bearer " + jwt.encode(claims, signer, algorithm="RS256"),
                    "X-Organization-ID": org or f"tenant-{name}"}

        def check_mcp(name, mode):
            print("SO_MCP_ROUTE_MODE=" + name + ":" + mode, flush=True)
            env = dict(os.environ, NODE_EXTRA_CA_CERTS=str(cert), MCP_RESOURCE_URL=MCP_RESOURCE,
                       ZITADEL_ISSUER=ISSUER, MCP_OAUTH_PROFILE="zitadel_project_roles",
                       MCP_ZITADEL_PROJECT_ID=MCP_PROJECT, MCP_ZITADEL_ORGANIZATION_ID="101",
                       MCP_ALLOWED_CLIENT_IDS=MCP_AGENT, ZITADEL_INTROSPECTION_CLIENT_ID="fixture",
                       ZITADEL_INTROSPECTION_CLIENT_SECRET="fixture", QDIP_GATEWAY_URL=CORE,
                       QDIP_API_KEY=keys["assignment"], MCP_SERVICEOPS_ORIGIN=SO)
            subprocess.run(["node", "test/e2e-serviceops-customer.mjs", "route", name, mode],
                           cwd=Path(os.environ["SO_MCP_CHECKOUT"]).resolve(), env=env, check=True)

        def managed_key(name):
            # Synthetic fixture secrets remain local to the ephemeral runner.
            with sqlite3.connect(temp / "serviceops.sqlite") as conn:
                ciphertext, = conn.execute(
                    "SELECT credential FROM module_settings WHERE organization_id=? AND module='ro'",
                    (f"tenant-{name}",)).fetchone()
            raw = Fernet(fernet_key.encode()).decrypt(ciphertext.encode()).decode()
            assert raw.startswith("ro-managed-v1:")
            return json.loads(raw.split(":", 1)[1])

        with httpx.Client(verify=str(cert), trust_env=False, timeout=140,
                          follow_redirects=False) as edge, httpx.Client(
                verify=str(cert), trust_env=False, timeout=60, follow_redirects=False) as so:
            wait_http(edge, EDGE + "/health")
            wait_http(so, SO + "/health", process)
            print("SO_RO_PHASE=HTTP_READY", flush=True)
            options = {"options": {"city": "warsaw", "depot_address": "Testowa 1"}}
            connect = SO + "/api/v1/modules/ro/connect"
            assert so.post(connect, headers=headers("a", operator=True), json=options).status_code == 403
            assert so.post(connect, headers=headers("a", org="tenant-b"), json=options).status_code == 403
            assert so.post(connect, headers=headers("a"), json={**options, "credential": "not-allowed-fixture"}).status_code == 422
            assert so.post(connect, headers=headers("a"), json={"options": {"city": "warsaw", "depot": DEPOT}}).status_code == 422
            resolve = EDGE + "/api/v1/customer-routes/resolve-depot"
            for key in ("coordinate_only", "platform", "assignment"):
                assert edge.post(resolve, headers={"X-API-Key": keys[key]},
                                 json=options["options"]).status_code == 403
            assert edge.post(resolve, json=options["options"]).status_code == 403
            for label in ("wrong", "platform", "assignment"):
                assert so.get(CORE + PROVISION, headers={"X-API-Key": keys[label]}).status_code in (401, 403)
                response = so.post(CORE + PROVISION, headers={"X-API-Key": keys[label]},
                                   json={"company_id": "tenant-a"})
                assert response.status_code in (401, 403)
            assert db.org_api_keys.count_documents({"serviceops_company_id": {"$exists": True}}) == 0
            orgs = []
            for name in ("a", "b"):
                print("SO_RO_PHASE=CONNECT", flush=True)
                tenant_options = options if name == "a" else {"options": {"city": "krakow", "depot_address": "Testowa 1"}}
                response = so.post(connect, headers=headers(name), json=tenant_options)
                assert response.status_code == 204
                managed = managed_key(name)
                keys[name] = managed["key"]
                record = db.org_api_keys.find_one({"serviceops_company_id": f"tenant-{name}", "revoked_at": None})
                assert record["id"] == managed["key_id"]
                assert record["key_hash"] == hashlib.sha256(keys[name].encode()).hexdigest()
                assert record["allowed_capabilities"] == [COORD, ADDRESS] and record["scopes"] == ["plugins:execute"]
                assert record["org_id"] not in (ORG_A, ORG_B)
                orgs.append(record["org_id"])
                assert so.post(connect, headers=headers(name), json=tenant_options).status_code == 204
                assert managed_key(name)["key_id"] == managed["key_id"]
                assert db.org_api_keys.count_documents({"serviceops_company_id": f"tenant-{name}"}) == 1
                ro_module = next(m for m in so.get(SO + "/api/v1/modules", headers=headers(name)).json()
                                 if m["id"] == "ro")
                assert ro_module["state"] == "connected"
                assert ro_module["options"] == tenant_options["options"]
                with sqlite3.connect(temp / "serviceops.sqlite") as conn:
                    saved, = conn.execute("SELECT options FROM module_settings WHERE organization_id=? AND module='ro'",
                                          (f"tenant-{name}",)).fetchone()
                expected_depot = DEPOT if name == "a" else KRAKOW_DEPOT
                assert json.loads(saved)["depot"] == expected_depot
                for address, code in (("Missing 9999", "RO_ADDRESS_NOT_FOUND"),
                                      ("Ambiguous 2", "RO_ADDRESS_AMBIGUOUS")):
                    invalid = so.post(connect, headers=headers(name),
                                      json={"options": {**tenant_options["options"], "depot_address": address}})
                    assert invalid.status_code == 422 and invalid.json()["code"] == code
                    assert managed_key(name)["key_id"] == managed["key_id"]
                persisted = next(m for m in so.get(SO + "/api/v1/modules", headers=headers(name)).json()
                                 if m["id"] == "ro")
                assert persisted["state"] == "connected" and persisted["options"] == tenant_options["options"]
                assert edge.post(resolve, json=tenant_options["options"],
                                 headers={"X-API-Key": keys[name], "Origin": "https://example.invalid"}).status_code == 403
                print("SO_RO_PHASE=PROBE", flush=True)
                probe = so.post(SO + "/api/v1/modules/ro/test", headers=headers(name))
                assert probe.status_code == 200 and probe.json()["ok"] is True
                print("SO_RO_PHASE=PROPOSAL", flush=True)
                proposal = so.post(SO + "/api/v1/modules/ro/route-proposal", headers=headers(name),
                                   json={"order_ids": [f"order-{name}"], "driver_count": 1})
                assert proposal.status_code == 200
                value = proposal.json()
                assert value["status"] == "ok" and value["advisory"] is True
                assert value["aliases"] == {"o0": f"order-{name}"}
                assert_result(value["result"])
                assert value["result"]["city"] == ("warsaw" if name == "a" else "krakow")
                assert keys[name] not in so.get(SO + "/api/v1/modules", headers=headers(name)).text
            assert len(set(orgs)) == 2
            assert db.organizations.count_documents({"serviceops_company_id": {"$exists": True}}) == 2
            print("SO_RO_DEPOT_ADDRESS=PASS", flush=True)
            print("SO_RO_MANAGED_PROVISIONING=PASS", flush=True)
            print("SO_RO_REAL_COORDINATE_CHAIN=PASS", flush=True)
            if MCP_ROUTE_E2E:
                for name in ("a", "b"):
                    response = so.put(SO + "/api/v1/mcp/customer-connection", headers=headers(name), json={"enabled": True})
                    assert response.status_code == 200
                    check_mcp(name, "allow")
                if MCP_MANAGEMENT_E2E:
                    check_mcp("a", "management-disabled")
                    setting = SO + "/api/v1/mcp/customer-management"
                    assert so.put(setting, headers=headers("a", operator=True), json={"enabled": True}).status_code == 403
                    assert so.put(setting, headers=headers("a"), json={"enabled": True}).status_code == 200
                    order_url = SO + "/api/v1/orders/order-a"
                    before = so.get(order_url, headers=headers("a")).json()
                    context = {k: v for k, v in before["context"].items() if k not in ("latitude", "longitude")}
                    cleared = so.put(order_url, headers=headers("a"), json={"revision": before["revision"],
                        "subject": before["subject"], "context": context, "scheduled_at": before["scheduled_at"],
                        "due_at": before["due_at"], "key": "clear-fixture-coordinates"})
                    assert cleared.status_code == 200
                    check_mcp("a", "management-write")
                    after = so.get(order_url, headers=headers("a")).json()
                    assert after["context"] == before["context"]
                    assert after["revision"] == before["revision"] + 2
                    assert so.put(setting, headers=headers("a"), json={"enabled": False}).status_code == 200
                    check_mcp("a", "management-disabled")
                    assert so.put(setting, headers=headers("a"), json={"enabled": True}).status_code == 200
                    print("SO_MCP_MANAGEMENT_RO_POLAND=PASS", flush=True)
                # These are disposable fixture rows, not production quota mutations.
                from serviceops_api import plans
                for kind in ("ro.route", "mcp.call"):
                    with sqlite3.connect(temp / "serviceops.sqlite") as conn:
                        event = conn.execute(
                            "INSERT INTO usage_events(organization_id,at,kind,units,duration_ms,ok) VALUES (?,?,?,?,?,?)",
                            ("tenant-a", int(time.time()), kind, plans.DEFAULT_USAGE_QUOTAS["trial"][kind], 0, 1)).lastrowid
                    try:
                        check_mcp("a", "quota")
                    finally:
                        with sqlite3.connect(temp / "serviceops.sqlite") as conn:
                            conn.execute("DELETE FROM usage_events WHERE id=?", (event,))
                assert so.put(SO + "/api/v1/mcp/customer-connection", headers=headers("a"), json={"enabled": False}).status_code == 200
                check_mcp("a", "deny")
                assert so.put(SO + "/api/v1/mcp/customer-connection", headers=headers("a"), json={"enabled": True}).status_code == 200
                if MCP_MANAGEMENT_E2E:
                    check_mcp("a", "management-disabled")
                    assert so.put(SO + "/api/v1/mcp/customer-management", headers=headers("a"), json={"enabled": True}).status_code == 200
                grant = {"organization_id": ORG_A, "agent_client_id": MCP_AGENT}
                assert db.sdk_application_delegations.update_one(grant, {"$set": {"status": "revoked"}}).matched_count == 1
                check_mcp("a", "deny")
                assert db.sdk_application_delegations.update_one(grant, {"$set": {"status": "active"}}).matched_count == 1
                print("SO_MCP_ROUTE_POLAND_REAL_CHAIN=PASS", flush=True)

            print("SO_RO_PHASE=SO_FIELD_ADAPTER", flush=True)
            for name in ("a", "b"):
                body = {"order_ids": [f"order-{name}"], "driver_count": 1,
                        "schedule": {"day": "2026-12-01",
                                     "crews": [{"worker_id": f"worker-{name}", "shift_start_minute": 480,
                                                "shift_end_minute": 900}],
                                     "windows": [{"order_id": f"order-{name}", "window_start_minute": 540,
                                                  "window_end_minute": 630}]}}
                proposal = so.post(SO + "/api/v1/modules/ro/route-proposal", headers=headers(name), json=body)
                assert proposal.status_code == 200
                value = proposal.json()
                assert value["status"] == "ok" and value["advisory"] is True
                assert value["result"]["status"] == "FEASIBLE"
                assert value["result"]["distance_basis"] == "OSRM_DRIVING_STREET_NETWORK"
                assert value["result"]["field_schedule_version"] == "field-service.v1"
                if POLAND_CONSOLIDATED:
                    assert value["result"]["graph_id"].startswith("osrm-private/poland/mld/")
                assert value["result"]["city"] == ("warsaw" if name == "a" else "krakow")
                assert set(value["aliases"].values()) == {f"order-{name}", f"fixed-{name}"}
                assert set(value["worker_aliases"].values()) == {f"worker-{name}"}
                route, = value["result"]["routes"]
                assert value["worker_aliases"][route["driver_id"]] == f"worker-{name}"
                fixed = next(s for s in route["stops"] if value["aliases"][s["id"]] == f"fixed-{name}")
                assert fixed["arrival_minute"] == 660 and fixed["service_end_minute"] == 720
                assert route["return_minute"] <= 900
                assert value["result"]["unassigned_stop_ids"] == []
                assert set(value["result"]["travel_matrix"]["stop_ids"]) == {"DEPOT", *value["aliases"]}
                assert so.get(SO + f"/api/v1/orders/order-{name}", headers=headers(name)).json()["state"] == "draft"
                invalid = {**body, "schedule": {**body["schedule"], "windows": []}}
                assert so.post(SO + "/api/v1/modules/ro/route-proposal", headers=headers(name), json=invalid).status_code == 422
            print("SO_RO_FIELD_ADAPTER_REAL_GRAPH=PASS", flush=True)
            print("SO_RO_KRAKOW_FIELD_ADAPTER=PASS", flush=True)
            if POLAND_CONSOLIDATED:
                print("SO_RO_POLISH_CITY_ALIASES=PASS", flush=True)

            print("SO_RO_PHASE=POLAND_COVERAGE", flush=True)
            national = {"options": {"city": "poland", "locality": "Gdańsk", "depot_address": "Testowa 1"}}
            assert so.post(connect, headers=headers("a"), json=national).status_code == 204
            assert managed_key("a")["key"] == keys["a"]
            module = next(m for m in so.get(SO + "/api/v1/modules", headers=headers("a")).json()
                          if m["id"] == "ro")
            assert module["options"] == national["options"] and module["state"] == "connected"
            lookup = {"city": "poland", "depot_address": "7, Nowa Wieś"}
            assert edge.post(resolve, json=lookup, headers={"X-API-Key": keys["a"]}).json()["detail"]["code"] == "GEOCODER_AMBIGUOUS"
            lookup["depot_address"] = "7, Nowa Wieś, 32-001"
            value = edge.post(resolve, json=lookup, headers={"X-API-Key": keys["a"]})
            assert value.status_code == 200 and value.json()["depot"] == KRAKOW_DEPOT
            for city in ("kyiv", "berlin"):
                assert so.post(connect, headers=headers("a"), json={
                    "options": {"city": city, "depot_address": "Testowa 1"}
                }).status_code == 422
            # Actual national graph, two distinct Polish cities. A long cross-city
            # itinerary can be infeasible under the existing 480-minute shift.
            national_payload = {"city": "poland", "driver_count": 1,
                                "depot": {"latitude": 54.3520, "longitude": 18.6466},
                                "deliveries": [{"id": "job", "latitude": 54.3525, "longitude": 18.6469}],
                                "time_limit_seconds": 1}
            national_route = edge.post(EDGE + "/api/v1/customer-routes/solve",
                                       json=national_payload, headers={"X-API-Key": keys["a"]})
            assert national_route.status_code == 200
            assert national_route.json()["city"] == "poland"
            assert national_route.json()["graph_id"].startswith("osrm-private/poland/mld/")
            assert_result(national_route.json())
            national_payload["depot"], national_payload["deliveries"] = DEPOT, [{"id": "job", **STOP}]
            national_route = edge.post(EDGE + "/api/v1/customer-routes/solve",
                                       json=national_payload, headers={"X-API-Key": keys["a"]})
            assert national_route.status_code == 200
            assert national_route.json()["graph_id"].startswith("osrm-private/poland/mld/")
            assert_result(national_route.json())
            # Restore legacy fixtures for the pre-existing lifecycle regression.
            assert so.post(connect, headers=headers("a"), json=options).status_code == 204
            print("SO_RO_POLAND_NATIONAL_GRAPH=PASS", flush=True)

            print("SO_RO_PHASE=DENIALS", flush=True)
            foreign = so.post(SO + "/api/v1/modules/ro/route-proposal", headers=headers("a"),
                              json={"order_ids": ["order-b"], "driver_count": 1})
            assert foreign.status_code in (403, 404)
            target = EDGE + "/api/v1/customer-routes/solve"
            assert edge.post(target, json={}).status_code == 403
            assert edge.post(target, json={}, headers={"X-API-Key": keys["wrong"]}).status_code == 403
            assert edge.post(target, json={}, headers={"X-API-Key": keys["platform"]}).status_code == 403
            assert edge.post(target, json={}, headers={"X-API-Key": keys["a"],
                                                       "Origin": "https://example.invalid"}).status_code == 403
            assert edge.post(target+"?query=forbidden", json={},
                             headers={"X-API-Key": keys["a"]}).status_code == 400
            assert edge.get(EDGE+"/api/v1/customer-routes/admin").status_code == 404
            print("SO_RO_TENANT_AND_EDGE_DENIALS=PASS", flush=True)

            print("SO_RO_PHASE=FIELD_SCHEDULE", flush=True)
            scheduled = {"city": "warsaw", "driver_count": 1, "depot": DEPOT,
                         "deliveries": [{"id": "job", **STOP}], "time_limit_seconds": 1,
                         "field_schedule": {"version": "field-service.v1", "crews": [
                             {"id": "crew", "shift_start_minute": 480, "shift_end_minute": 720}],
                             "stops": [{"id": "job", "service_minutes": 60,
                                        "window_start_minute": 540, "window_end_minute": 600,
                                        "eligible_crew_ids": ["crew"], "required": True}],
                             "include_travel_matrix": True}}
            reply = edge.post(target, json=scheduled, headers={"X-API-Key": keys["a"]})
            assert reply.status_code == 200
            value = reply.json()
            assert_result(value)
            assert value["field_schedule_version"] == "field-service.v1"
            route, = value["routes"]
            stop, = route["stops"]
            assert route["driver_id"] == "crew"
            assert stop["arrival_minute"] == 540 and stop["service_end_minute"] == 600
            assert route["return_minute"] <= 720
            assert value["travel_matrix"]["stop_ids"] == ["DEPOT", "job"]
            scheduled["field_schedule"]["stops"][0]["service_minutes"] = 61
            invalid = edge.post(target, json=scheduled, headers={"X-API-Key": keys["a"]})
            assert invalid.status_code == 422
            print("RO_FIELD_SERVICE_REAL_GRAPH=PASS", flush=True)

            print("SO_RO_PHASE=REVOCATION", flush=True)
            assert db.org_api_keys.update_one({"id": managed_key("a")["key_id"]},
                                             {"$set": {"revoked_at": "fixture-revoked"}}).matched_count == 1
            denied = edge.post(target, json={}, headers={"X-API-Key": keys["a"]})
            assert denied.status_code == 403
            proposal = so.post(SO + "/api/v1/modules/ro/route-proposal", headers=headers("a"),
                               json={"order_ids": ["order-a"], "driver_count": 1})
            assert proposal.status_code == 200 and proposal.json()["status"] == "unavailable"
            # Explicit owner reconnect after a remote revoke rotates the slot.
            assert so.post(connect, headers=headers("a"), json=options).status_code == 204
            replacement = managed_key("a")
            assert replacement["key"] != keys["a"]
            assert edge.post(target, json={}, headers={"X-API-Key": keys["a"]}).status_code == 403
            assert edge.post(target, json={}, headers={"X-API-Key": replacement["key"]}).status_code == 422
            assert so.post(SO + "/api/v1/modules/ro/disconnect", headers=headers("a")).status_code == 204
            assert db.org_api_keys.find_one({"id": replacement["key_id"]})["revoked_at"] is not None
            assert edge.post(target, json={}, headers={"X-API-Key": replacement["key"]}).status_code == 403
            assert edge.post(target, json={}, headers={"X-API-Key": keys["b"]}).status_code == 422
            if MCP_ROUTE_E2E:
                check_mcp("a", "ro-disabled")
            assert db.org_api_keys.count_documents({"serviceops_company_id": "tenant-a"}) == 1
            print("SO_RO_MANAGED_REVOKE_ROTATE=PASS", flush=True)
            if MCP_MANAGEMENT_E2E:
                check_mcp("a", "module-management")
            print("SO_RO_PHASE=OUTAGE", flush=True)
            docker("stop", CONTAINERS[2])
            proposal = so.post(SO + "/api/v1/modules/ro/route-proposal", headers=headers("b"),
                               json={"order_ids": ["order-b"], "driver_count": 1})
            assert proposal.status_code == 200 and proposal.json()["status"] == "unavailable"
            order = so.get(SO + "/api/v1/orders/order-b", headers=headers("b"))
            assert order.status_code == 200
            confirmed = so.post(SO + "/api/v1/orders/order-b/confirm", headers=headers("b"),
                                json={"revision": order.json()["revision"], "key": "confirm-b"})
            assert confirmed.status_code == 200
            expected_collections = {"organizations", "org_api_keys", "sdk_application_owners", "sdk_credential_reconcile_locks"}
            if MCP_ROUTE_E2E:
                expected_collections.add("sdk_application_delegations")
            assert set(db.list_collection_names()) <= expected_collections
            assert db.sdk_credential_reconcile_locks.count_documents({}) == 0
            print("SO_RO_REVOCATION_OUTAGE_MANUAL_CORE=PASS", flush=True)
    finally:
        stop_serviceops(process)
        mongo.close()


def main() -> None:
    assert os.environ.get("GITHUB_ACTIONS") == "true"
    with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as folder:
        try:
            scenario(Path(sys.argv[1]).resolve(), Path(folder).resolve(), Path(sys.argv[2]).resolve(),
                     bootstrap_only=sys.argv[3:] == ["--check-operator-bootstrap"])
        except Exception as exc:
            # Report only a line number in this public test, never a private traceback.
            frames = [frame for frame in traceback.extract_tb(exc.__traceback__)
                      if Path(frame.filename).resolve() == Path(__file__).resolve()]
            if frames:
                print(f"SO_RO_PUBLIC_TEST_LINE={frames[-1].lineno}", flush=True)
            print("SO_RO_ERROR_CLASS=" + type(exc).__name__, flush=True)
            raise
        finally:
            subprocess.run(["docker", "rm", "-f", *CONTAINERS], check=False,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(["docker", "network", "rm", NETWORK], check=False,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if sys.argv[3:] != ["--check-operator-bootstrap"]:
        print("SO_RO_E2E_RESULT=PASS", flush=True)


if __name__ == "__main__":
    if sys.argv[1:] == ["--serve-so"]:
        run_so()
    elif sys.argv[1:] == ["--serve-core-mcp"]:
        run_core_mcp()
    elif sys.argv[1:] == ["--check-so-startup"]:
        check_serviceops_startup()
    else:
        main()
