"""Real HTTP/SQLite → TLS edge → Core SDK03/Mongo → RO/OSRM.

Uses only invented tenants, synthetic identity-provider JWKS, public fixture
coordinates, and a disposable Docker network on the existing E2E runner.
The current SO caller is coordinate-only; field-service.v1 is independently
exercised through the same actual edge and ingress. No production credentials.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import secrets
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
MONGO = "mongodb://127.0.0.1:27019/qdip_ro_so_e2e"
NETWORK = "qdip-ro-so-e2e"
CONTAINERS = ("qdip-ro-edge-test", "qdip-ro-ingress-test", "qdip-ro-worker-test",
              "qdip-ro-osrm-test", "qdip-ro-mongo-test")
DEPOT = {"latitude": 52.2297, "longitude": 21.0122}
STOP = {"latitude": 52.2301, "longitude": 21.0124}


def docker(*args: str) -> None:
    subprocess.run(["docker", *args], check=True)


def start(name: str, alias: str, image: str, options: list[str] | None = None,
          env: dict[str, str] | None = None) -> None:
    flags = [value for key, val in (env or {}).items() for value in ("-e", key + "=" + val)]
    docker("run", "-d", "--name", name, "--network", NETWORK, "--network-alias", alias,
           *(options or []), *flags, image)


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
            core.create_customer(owner, f"client-{name}", "Synthetic customer")
            workflow = core.publish_workflow(owner, f"workflow-{name}", 1, {
                "name": "Synthetic workflow", "customer_acceptance": False,
                "stages": [{"id": "stage", "name": "Stage"}],
                "tasks": [{"id": "task", "stage_id": "stage", "name": "Task", "skills": []}],
            })
            order = core.create_order(owner, f"client-{name}", workflow, "Synthetic order",
                                      order_id=f"order-{name}", key=f"order-{name}")
            core.update_order(owner, order.id, order.revision, subject=order.subject,
                              context=dict(STOP), scheduled_at=None, due_at=None,
                              key=f"coordinates-{name}")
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


def start_serviceops(temp: Path, cert: Path, jwt_public: Path):
    db_path = temp / "serviceops.sqlite"
    print("SO_RO_PHASE=SEED_SO", flush=True)
    seed_so(db_path)
    print("SO_RO_PHASE=SO_SEEDED", flush=True)
    env = dict(os.environ, E2E_JWT_PUBLIC=str(jwt_public), SERVICEOPS_DB_PATH=str(db_path),
               SERVICEOPS_OIDC_ISSUER=ISSUER, SERVICEOPS_OIDC_AUDIENCE=PROJECT,
               SERVICEOPS_OIDC_CLIENT_ID="fixture-client", SERVICEOPS_RO_BASE_URL=EDGE,
               SERVICEOPS_SECRET_KEY=Fernet.generate_key().decode(), SSL_CERT_FILE=str(cert),
               NO_PROXY="127.0.0.1,localhost")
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
    keys = {label: secrets.token_hex(32) for label in ("a", "b", "wrong", "platform")}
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
    db.organizations.insert_many([{"id": org, "status": "active"} for org in (ORG_A, ORG_B)])
    for name, org, cap in (("a", ORG_A, COORD), ("b", ORG_B, COORD), ("wrong", ORG_B, ADDRESS)):
        db.org_api_keys.insert_one({
            "id": "fixture-" + name, "org_id": org, "key_hash": hashlib.sha256(
                keys[name].encode()).hexdigest(), "revoked_at": None, "scopes": ["plugins:execute"],
            "plugin_id": "route-optimizer", "allowed_capabilities": [cap],
        })
    print("SO_RO_PHASE=MONGO_SEEDED", flush=True)
    start(CONTAINERS[3], "ro-osrm", "qdip-ro-osrm-e2e", env={
        "QDIP_ROUTE_OSRM_GRAPH_ATTESTATION_TOKEN": attestation})
    start(CONTAINERS[2], "ro-worker", "qdip-ro-worker-e2e", env={
        "QDIP_RO_PRIVATE_HMAC_SECRET": signing,
        "QDIP_ROUTE_OSRM_WARSAW": "http://ro-osrm:5000",
        "QDIP_ROUTE_OSRM_GRAPH_ATTESTATION_TOKEN": attestation})
    wait_container_http(CONTAINERS[2], "http://127.0.0.1:8080/health/ready")
    wait_container_http(CONTAINERS[2], "http://ro-osrm:5000/nearest/v1/driving/21.0122,52.2297")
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
    process = start_serviceops(temp, cert, jwt_public)
    try:
        def headers(name):
            now = int(time.time())
            claims = {"iss": ISSUER, "sub": f"subject-{name}", "aud": PROJECT,
                      "iat": now, "exp": now+600}
            return {"Authorization": "Bearer " + jwt.encode(claims, signer, algorithm="RS256"),
                    "X-Organization-ID": f"tenant-{name}"}

        with httpx.Client(verify=str(cert), trust_env=False, timeout=140,
                          follow_redirects=False) as edge, httpx.Client(
                trust_env=False, timeout=60, follow_redirects=False) as so:
            wait_http(edge, EDGE + "/health")
            wait_http(so, SO + "/health", process)
            print("SO_RO_PHASE=HTTP_READY", flush=True)
            for name in ("a", "b"):
                print("SO_RO_PHASE=CONNECT", flush=True)
                response = so.post(SO + "/api/v1/modules/ro/connect", headers=headers(name),
                                   json={"credential": keys[name], "options": {
                                       "city": "warsaw", "depot": DEPOT}})
                assert response.status_code == 204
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
                assert keys[name] not in so.get(SO + "/api/v1/modules", headers=headers(name)).text
            print("SO_RO_REAL_COORDINATE_CHAIN=PASS", flush=True)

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
            assert db.org_api_keys.update_one({"id": "fixture-a"},
                                             {"$set": {"revoked_at": "fixture-revoked"}}).matched_count == 1
            denied = edge.post(target, json={}, headers={"X-API-Key": keys["a"]})
            assert denied.status_code == 403
            proposal = so.post(SO + "/api/v1/modules/ro/route-proposal", headers=headers("a"),
                               json={"order_ids": ["order-a"], "driver_count": 1})
            assert proposal.status_code == 200 and proposal.json()["status"] == "unavailable"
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
            assert set(db.list_collection_names()) <= {"organizations", "org_api_keys"}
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
