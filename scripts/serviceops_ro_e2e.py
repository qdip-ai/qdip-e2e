"""Real HTTP/SQLite → TLS edge → Core SDK03/Mongo → RO/OSRM.

Uses only invented tenants, synthetic identity-provider JWKS, public fixture
coordinates, and a disposable Docker network on the existing E2E runner.
Both coordinate and field-service.v1 proposals exercise the actual SO caller
through the same TLS edge and ingress, with Warsaw and Krakow road graphs. No production credentials.
"""
from __future__ import annotations

import hashlib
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
SO = "http://127.0.0.1:18444"
CORE = "http://127.0.0.1:18445"
PROVISION = "/api/v1/private-resource-access/applications/serviceops/ro-credential"
PROVISION_CAP = "serviceops.ro.connection.v1"
MONGO = "mongodb://127.0.0.1:27019/qdip_ro_so_e2e"
NETWORK = "qdip-ro-so-e2e"
CONTAINERS = ("qdip-ro-edge-test", "qdip-ro-ingress-test", "qdip-ro-worker-test",
              "qdip-ro-osrm-test", "qdip-ro-mongo-test", "qdip-ro-provisioner-test", "qdip-ro-osrm-krakow-test")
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
        uvicorn.run(app, host="127.0.0.1", port=18444, lifespan="off", access_log=False)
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


def seed_so(path: Path) -> None:
    from serviceops_api import plans
    from serviceops_api.auth import link_identity
    from serviceops_core import ServiceOpsCore

    core = ServiceOpsCore(str(path))
    try:
        for name in ("a", "b"):
            company = f"tenant-{name}"
            owner = core.bootstrap(company, f"owner-{name}")
            link_identity(core, issuer=ISSUER, subject=f"subject-{name}",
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


def start_serviceops(temp: Path, cert: Path, jwt_public: Path, provisioner=None, fernet_key=None):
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
            with httpx.Client(trust_env=False, timeout=1) as client:
                wait_http(client, SO + "/health", process)
                wait_http(client, SO + "/readyz", process)
            print("SO_RO_STARTUP=PASS", flush=True)
        finally:
            stop_serviceops(process)


def scenario(ro: Path, temp: Path) -> None:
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
    keys = {label: secrets.token_hex(32) for label in ("wrong", "platform", "provisioner", "assignment")}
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
    db.organizations.insert_many([
        {"id": ORG_A, "status": "active", "identity_provider": "zitadel",
         "zitadel_issuer": ISSUER, "zitadel_organization_id": "101"},
        {"id": ORG_B, "status": "active"},
    ])
    db.sdk_application_owners.insert_one({
        "organization_id": ORG_A, "plugin_id": "qdip-serviceops", "status": "active",
        "zitadel_issuer": ISSUER, "zitadel_organization_id": "101",
        "zitadel_application_id": "303", "zitadel_project_id": PROJECT,
        "owner_subject": "404", "oidc_client_id": "fixture-client",
    })
    for name, org, plugin, cap, scopes in (
        ("wrong", ORG_B, "route-optimizer", ADDRESS, ["plugins:execute"]),
        ("provisioner", ORG_A, "qdip-serviceops", PROVISION_CAP, ["plugins:read"]),
        ("assignment", ORG_A, "qdip-serviceops", "serviceops.assignment.propose", ["plugins:read", "plugins:execute"]),
    ):
        db.org_api_keys.insert_one({
            "id": "fixture-" + name, "org_id": org, "key_hash": hashlib.sha256(
                keys[name].encode()).hexdigest(), "revoked_at": None, "scopes": scopes,
            "plugin_id": plugin, "allowed_capabilities": [cap],
        })
    # Actual deployed Core API router/middleware; no mock provisioning response.
    start(CONTAINERS[5], "ro-provisioner", "qdip-ro-provisioner-e2e",
          ["-p", "127.0.0.1:18445:8000"],
          {"API_KEY": keys["platform"], "MONGODB_URL": "mongodb://ro-mongo:27017/qdip_ro_so_e2e",
           "DIP_RATE_LIMIT_WRITE": "300", "DIP_RATE_LIMIT_READ": "300"},
          command=["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000",
                   "--lifespan", "off", "--no-access-log"])
    wait_container_http(CONTAINERS[5], "http://127.0.0.1:8000/health")
    print("SO_RO_PHASE=MONGO_SEEDED", flush=True)
    start(CONTAINERS[3], "ro-osrm", "qdip-ro-osrm-e2e", env={
        "QDIP_ROUTE_OSRM_GRAPH_ATTESTATION_TOKEN": attestation})
    start(CONTAINERS[6], "ro-osrm-krakow", "qdip-ro-osrm-krakow-e2e", env={
        "QDIP_ROUTE_OSRM_GRAPH_ATTESTATION_TOKEN": attestation})
    start(CONTAINERS[2], "ro-worker", "qdip-ro-worker-e2e", env={
        "QDIP_RO_PRIVATE_HMAC_SECRET": signing,
        "QDIP_ROUTE_OSRM_WARSAW": "http://ro-osrm:5000",
        "QDIP_ROUTE_OSRM_KRAKOW": "http://ro-osrm-krakow:5000",
        "QDIP_ROUTE_OSRM_GRAPH_ATTESTATION_TOKEN": attestation})
    wait_container_http(CONTAINERS[2], "http://127.0.0.1:8080/health/ready")
    wait_container_http(CONTAINERS[2], "http://ro-osrm:5000/nearest/v1/driving/21.0122,52.2297")
    wait_container_http(CONTAINERS[2], "http://ro-osrm-krakow:5000/nearest/v1/driving/19.9450,50.0647")
    print("SO_RO_PHASE=ROAD_READY", flush=True)
    start(CONTAINERS[1], "ro-sdk-ingress.railway.internal", "qdip-ro-ingress-e2e", env={
        "API_KEY": keys["platform"], "MONGODB_URL": "mongodb://ro-mongo:27017/qdip_ro_so_e2e",
        "ROUTE_CUSTOMER_API_ENABLED": "true", "ROUTE_CUSTOMER_ADDRESS_API_ENABLED": "true",
        "ROUTE_CUSTOMER_WORKER_ENABLED": "true", "ROUTE_CUSTOMER_WORKER_URL": "http://ro-worker:8080",
        "ROUTE_CUSTOMER_WORKER_SECRET": signing, "ROUTE_CUSTOMER_PREAUTH_REQUESTS_PER_MINUTE": "100",
        "DIP_RATE_LIMIT_WRITE": "300", "DIP_RATE_LIMIT_READ": "300"})
    wait_container_http(CONTAINERS[1], "http://127.0.0.1:8000/health")
    print("SO_RO_PHASE=INGRESS_LIVE", flush=True)
    start(CONTAINERS[0], "ro-edge", "qdip-ro-edge-e2e", [
        "-p", "127.0.0.1:18443:8080",
        "-v", str(overlay) + ":/etc/nginx/templates/default.conf.template:ro",
        "-v", str(cert) + ":/test-certs/cert.pem:ro",
        "-v", str(tls_key) + ":/test-certs/tls.key:ro",
    ], {"PORT": "8080", "RO_SDK03_PROXY_ENABLED": "true"})
    fernet_key = Fernet.generate_key().decode()
    process = start_serviceops(temp, cert, jwt_public, keys["provisioner"], fernet_key)
    try:
        def headers(name, *, operator=False, org=None):
            now = int(time.time())
            subject = f"operator-subject-{name}" if operator else f"subject-{name}"
            claims = {"iss": ISSUER, "sub": subject, "aud": PROJECT,
                      "iat": now, "exp": now+600}
            return {"Authorization": "Bearer " + jwt.encode(claims, signer, algorithm="RS256"),
                    "X-Organization-ID": org or f"tenant-{name}"}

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
                trust_env=False, timeout=60, follow_redirects=False) as so:
            wait_http(edge, EDGE + "/health")
            wait_http(so, SO + "/health", process)
            print("SO_RO_PHASE=HTTP_READY", flush=True)
            options = {"options": {"city": "warsaw", "depot": DEPOT}}
            connect = SO + "/api/v1/modules/ro/connect"
            assert so.post(connect, headers=headers("a", operator=True), json=options).status_code == 403
            assert so.post(connect, headers=headers("a", org="tenant-b"), json=options).status_code == 403
            assert so.post(connect, headers=headers("a"), json={**options, "credential": "not-allowed-fixture"}).status_code == 422
            for label in ("wrong", "platform", "assignment"):
                response = so.post(CORE + PROVISION, headers={"X-API-Key": keys[label]},
                                   json={"company_id": "tenant-a"})
                assert response.status_code in (401, 403)
            assert db.org_api_keys.count_documents({"serviceops_company_id": {"$exists": True}}) == 0
            orgs = []
            for name in ("a", "b"):
                print("SO_RO_PHASE=CONNECT", flush=True)
                tenant_options = options if name == "a" else {"options": {"city": "krakow", "depot": KRAKOW_DEPOT}}
                response = so.post(connect, headers=headers(name), json=tenant_options)
                assert response.status_code == 204
                managed = managed_key(name)
                keys[name] = managed["key"]
                record = db.org_api_keys.find_one({"serviceops_company_id": f"tenant-{name}", "revoked_at": None})
                assert record["id"] == managed["key_id"]
                assert record["key_hash"] == hashlib.sha256(keys[name].encode()).hexdigest()
                assert record["allowed_capabilities"] == [COORD] and record["scopes"] == ["plugins:execute"]
                assert record["org_id"] not in (ORG_A, ORG_B)
                orgs.append(record["org_id"])
                assert so.post(connect, headers=headers(name), json=tenant_options).status_code == 204
                assert managed_key(name)["key_id"] == managed["key_id"]
                assert db.org_api_keys.count_documents({"serviceops_company_id": f"tenant-{name}"}) == 1
                assert "connected" in so.get(SO + "/api/v1/modules", headers=headers(name)).text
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
            print("SO_RO_MANAGED_PROVISIONING=PASS", flush=True)
            print("SO_RO_REAL_COORDINATE_CHAIN=PASS", flush=True)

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
            assert db.org_api_keys.count_documents({"serviceops_company_id": "tenant-a"}) == 1
            print("SO_RO_MANAGED_REVOKE_ROTATE=PASS", flush=True)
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
            assert set(db.list_collection_names()) <= {"organizations", "org_api_keys", "sdk_application_owners"}
            print("SO_RO_REVOCATION_OUTAGE_MANUAL_CORE=PASS", flush=True)
    finally:
        stop_serviceops(process)
        mongo.close()


def main() -> None:
    assert os.environ.get("GITHUB_ACTIONS") == "true"
    with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as folder:
        try:
            scenario(Path(sys.argv[1]).resolve(), Path(folder).resolve())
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
    print("SO_RO_E2E_RESULT=PASS", flush=True)


if __name__ == "__main__":
    if sys.argv[1:] == ["--serve-so"]:
        run_so()
    elif sys.argv[1:] == ["--check-so-startup"]:
        check_serviceops_startup()
    else:
        main()
