"""Synthetic RR -> Core -> Kernel HTTP acceptance; no SDK-02 process."""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import secrets
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

import certifi
import httpx
from pymongo import MongoClient

from app.plugins.registration_catalog import registration_digest, remote_catalog_id

from serviceops_rr_e2e import PG, RR, migrate
from serviceops_ro_e2e import CORE, ORG_A, ORG_B, create_identity_fixture, wait_http, stop_serviceops
from rr_service_e2e import _assertion, _economic_source, _scheduling_body
from rr_sdk_worker.rr_spec import make_spec

MONGO = "mongodb://127.0.0.1:27019/qdip_rr_stateless_e2e?replicaSet=rrtest&directConnection=true"
BASE = "/api/v1/readiness-recovery"
SCHED = "readiness-recovery.scheduling.plan.v1"
ECON = "readiness-recovery.economic-state.plan.v2"


def run(backend: Path, rr: Path, temp: Path) -> None:
    cert, tls_key, _, _ = create_identity_fixture(temp)
    ca = Path(certifi.where())
    original_ca = ca.read_bytes()
    children = []
    mongo = MongoClient(MONGO, serverSelectionTimeoutMS=5000)
    try:
        ca.write_bytes(original_ca + b"\n" + cert.read_bytes())
        asyncio.run(migrate(rr))
        db = mongo.get_default_database()
        assert not db.list_collection_names()
        created = datetime.now(timezone.utc).isoformat()
        db.organizations.insert_many([
            {"id": org, "name": "Synthetic", "status": "active", "created_at": created}
            for org in (ORG_A, ORG_B)
        ])
        scheduling, economic, foreign, operator, secret, platform = (
            secrets.token_hex(32) for _ in range(6)
        )
        for kid, key, org, cap in (
            ("rr-scheduling", scheduling, ORG_A, SCHED),
            ("rr-economic", economic, ORG_A, ECON),
            ("rr-foreign", foreign, ORG_B, SCHED),
        ):
            db.org_api_keys.insert_one({
                "id": kid, "org_id": org, "key_hash": hashlib.sha256(key.encode()).hexdigest(),
                "revoked_at": None, "scopes": ["plugins:execute"], "plugin_id": "qdip-rr",
                "allowed_capabilities": [cap], "name": kid, "key_prefix": key[:12],
                "environment": "production", "created_at": created, "created_by": "fixture",
                "expires_at": None, "last_used_at": None,
            })
        # Reuse the production registry contract; no stateless ID allowlist.
        declaration = {
            "application_id": "readiness-recovery", "version": "1",
            "organization_id": ORG_A, "plugin_id": "qdip-rr",
            "plugin_version": "1.0.0", "launch_url": "https://rr.qdip.ai",
            "capabilities": {SCHED: "1", ECON: "1"},
        }
        binding = {"kind": "sdk-plugin", "organization_id": ORG_A,
                   "plugin_id": "qdip-rr", "plugin_version": "1.0.0"}
        db.application_publications.insert_one({
            "_id": declaration["application_id"], "status": "published",
            "version": declaration["version"], "runtime_binding": binding,
            "launch_url": declaration["launch_url"],
            "required_capabilities": [
                {"plugin_id": "qdip-rr", "plugin_version": "1.0.0",
                 "capability_id": cap, "capability_version": "1"}
                for cap in sorted((SCHED, ECON))
            ],
        })
        registration = {
            "kind": "remote", "tenant_id": ORG_A, "plugin_id": "qdip-rr",
            "worker_key_id": "historical-review-only", "version": "1.0.0",
            "capabilities": declaration["capabilities"], "capability_contracts": {},
        }
        digest = registration_digest(registration)
        catalog_id = remote_catalog_id(ORG_A, "qdip-rr")
        db.plugin_publications.insert_one({
            "_id": catalog_id, "registration": registration,
            "security": {"state": "approved",
                         "approval_source": "trusted_first_party_manual",
                         "approved_manifest_sha256": digest},
        })
        assert "REMOTE_STATELESS_BINDINGS" not in os.environ

        def launch(cwd, target, port, **env):
            args = [sys.executable, "-m", "uvicorn", target, "--host", "127.0.0.1",
                    "--port", str(port), "--ssl-certfile", str(cert), "--ssl-keyfile",
                    str(tls_key), "--no-access-log"]
            args += ["--lifespan", "off"] if port == 18445 else ["--factory"]
            p = subprocess.Popen(args, cwd=cwd, env=dict(os.environ, SSL_CERT_FILE=str(ca), **env))
            children.append(p)
            return p

        core = launch(backend, "app.main:app", 18445, API_KEY=platform, MONGODB_URL=MONGO,
                      QDIP_APPLICATIONS_JSON=json.dumps([declaration]),
                      QDIP_TRUSTED_REMOTE_MANIFESTS=digest, DIP_RATE_LIMIT_WRITE="300",
                      DIP_RATE_LIMIT_READ="300")
        op_hash = hashlib.sha256(operator.encode()).hexdigest()
        def credentials(scope):
            return json.dumps([{"key_sha256": op_hash, "organization_id": ORG_A, "scopes": [scope]}])
        rr_env = dict(
            RR_QA_ONLY="1", RAILWAY_ENVIRONMENT_NAME="qa", RR_TEST_POSTGRES_DSN=PG,
            RR_READ_CREDENTIALS_JSON=credentials("decisions:read"),
            RR_WRITE_CREDENTIALS_JSON=credentials("decisions:execute"),
            RR_QDIP_GATEWAY_URL=CORE, RR_SCHEDULING_GATEWAY_API_KEY=scheduling,
            RR_ECONOMIC_GATEWAY_API_KEY=economic, RR_SCHEDULING_QA_ENABLED="1",
            RR_ECONOMIC_SNAPSHOTS_QA_ENABLED="1", RR_ECONOMIC_S2S_QA_ENABLED="1",
            RR_OPERATOR_ACTOR_REQUIRED="1", RR_ACTOR_ASSERTION_SECRET=secret,
            RR_ECONOMIC_EVIDENCE_HMAC_KEY=secrets.token_hex(32),
        )
        with httpx.Client(verify=str(ca), timeout=1, trust_env=False) as health:
            wait_http(health, CORE + "/health", core)
            service = launch(rr, "rr_server:create_qa_app", 18446, **rr_env)
            wait_http(health, RR + "/healthz", service)

        with httpx.Client(verify=str(ca), timeout=60, trust_env=False) as client:
            def post(path, body, expected, idem=None):
                idem = idem or uuid4().hex
                full = BASE + path
                response = client.post(RR + full, json=body, headers={
                    "x-api-key": operator, "idempotency-key": idem,
                    "x-qdip-actor-assertion": _assertion(body, org=ORG_A, key=operator,
                        secret=secret, path=full, idempotency=idem),
                })
                assert response.status_code == expected, (path, response.status_code)
                return response.json()

            body = _scheduling_body()
            idem = uuid4().hex
            first = post("/executions", body, 201, idem)
            execution = first["result"]["runtime"]["execution_result"]
            assert execution["backend_status"] == "OPTIMAL"
            assert post("/executions", body, 201, idem) == first
            print("RR_STATELESS_SCHEDULING=PASS", flush=True)

            source = _economic_source()
            post("/economic-v2/snapshots", source, 201)
            advice = {"snapshot_id": source["snapshot_id"], "execution_id": uuid4().hex}
            result = post("/economic-v2/advice", advice, 200)
            assert result["status"] == "OPTIMAL" and result["actionable"] is False
            assert post("/economic-v2/advice", advice, 200) == result
            print("RR_STATELESS_ECONOMIC=PASS", flush=True)

            scenario = {
                "snapshot_id": source["snapshot_id"], "execution_id": uuid4().hex,
                "reveal_slot": 1, "deferred_procurement_ids": [],
                "scenarios": [{"id": name, "probability_bps": 5000,
                               "probability_basis": "ASSUMED", "projected_request": source}
                              for name in ("early", "late")],
            }
            result = post("/economic-v2/scenario-advice", scenario, 200)
            assert result["execution_result"]["backend_status"] == "OPTIMAL"
            assert post("/economic-v2/scenario-advice", scenario, 200) == result
            print("RR_STATELESS_SCENARIO=PASS", flush=True)

            payload = {k: v for k, v in body["payload"].items() if k != "decision_id"}
            request = {"decision_spec": make_spec(payload, "pending-execution")}
            url = CORE + "/api/v1/remote-plugins/" + SCHED + "/invoke-spec"
            for key in (foreign, economic):
                assert client.post(url, json=request, headers={"x-api-key": key}).status_code == 403
            for collection, selector, field, denied_value, restored in (
                (db.application_publications, {"_id": "readiness-recovery"},
                 "status", "unpublished", "published"),
                (db.plugin_publications, {"_id": catalog_id},
                 "security.state", "revoked", "approved"),
            ):
                assert collection.update_one(selector, {"$set": {field: denied_value}}).matched_count == 1
                assert client.post(url, json=request, headers={"x-api-key": scheduling}).status_code == 403
                assert collection.update_one(selector, {"$set": {field: restored}}).matched_count == 1
            db.org_api_keys.update_one({"id": "rr-scheduling"}, {"$set": {"revoked_at": created}})
            # Resolver revocation is rechecked on every invocation, not a worker lease.
            assert client.post(url, json=request, headers={"x-api-key": scheduling}).status_code in (401, 403)
            # Rotate within the existing registry, without changing Gateway configuration.
            rotated = secrets.token_hex(32)
            rotated_row = db.org_api_keys.find_one({"id": "rr-scheduling"})
            assert rotated_row is not None
            rotated_row.pop("_id")
            rotated_row.update(id="rr-scheduling-rotated", name="rr-scheduling-rotated",
                               revoked_at=None, last_used_at=None,
                               key_hash=hashlib.sha256(rotated.encode()).hexdigest(),
                               key_prefix=rotated[:12])
            db.org_api_keys.insert_one(rotated_row)
            accepted = client.post(url, json=request, headers={"x-api-key": rotated})
            assert accepted.status_code == 200
            assert accepted.json()["execution_result"]["backend_status"] == "OPTIMAL"
            print("RR_STATELESS_DENIALS=PASS", flush=True)
            stop_serviceops(service)
            children.remove(service)
            service = launch(rr, "rr_server:create_qa_app", 18446, **rr_env)
            with httpx.Client(verify=str(ca), timeout=1, trust_env=False) as health:
                wait_http(health, RR + "/healthz", service)
            assert post("/executions", body, 201, idem) == first
            print("RR_STATELESS_RESTART_REPLAY=PASS", flush=True)
    finally:
        for child in reversed(children):
            stop_serviceops(child)
        mongo.close()
        ca.write_bytes(original_ca)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), Path(tmp))
