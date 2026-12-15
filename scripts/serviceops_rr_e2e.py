"""Real SO SQLite -> RR TLS edge -> Next web -> RR API -> Core Mongo/Kernel."""
from __future__ import annotations

import asyncio
import base64
import hashlib
import http.client
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess
import sys
import tempfile
import time
import traceback
from datetime import datetime, timedelta, timezone

import certifi
import httpx
import jwt
from cryptography.fernet import Fernet
from pymongo import MongoClient

from serviceops_ro_e2e import (
    create_identity_fixture, seed_so, run_so, wait_http, stop_serviceops,
    ISSUER, PROJECT, ORG_A, ORG_B, SO, CORE,
)

RR = "https://127.0.0.1:18446"
MONGO = "mongodb://127.0.0.1:27019/qdip_rr_so_e2e?replicaSet=rrtest&directConnection=true"
RR_PATH = "/api/v1/readiness-recovery/serviceops/"
PG = "postgresql://rr_ci:rr_ci_ephemeral_only@127.0.0.1:5432/rr_test"
RR_WEB_PORT = 18447
RR_API_PORT = 8001


def seed_core(db, provisioner, wrong):
    created = datetime.now(timezone.utc).isoformat()
    db.organizations.insert_many([
        {"id": ORG_A, "name": "Fixture owner", "status": "active", "identity_provider": "zitadel",
         "zitadel_issuer": ISSUER, "zitadel_organization_id": "101", "created_at": created,
         "ownership_verified_at": created},
        {"id": ORG_B, "name": "Unrelated fixture", "status": "active", "created_at": created},
    ])
    db.sdk_application_owners.insert_one({
        "organization_id": ORG_A, "plugin_id": "qdip-serviceops", "status": "active",
        "zitadel_issuer": ISSUER, "zitadel_organization_id": "101",
        "zitadel_application_id": "303", "zitadel_project_id": PROJECT,
        "owner_subject": "404", "oidc_client_id": "fixture-client",
    })
    for name, key, org, plugin, cap, scopes in (
        ("rr-provisioner", provisioner, ORG_A, "qdip-serviceops", "serviceops.rr.connection.v1", ["plugins:read"]),
        ("wrong", wrong, ORG_B, "route-optimizer", "route-optimizer.customer-coordinate-vrp.v1", ["plugins:execute"]),
    ):
        db.org_api_keys.insert_one({
            "id": name, "org_id": org, "key_hash": hashlib.sha256(key.encode()).hexdigest(),
            "revoked_at": None, "scopes": scopes, "plugin_id": plugin, "allowed_capabilities": [cap],
            "name": name, "key_prefix": key[:12], "environment": "production",
            "created_at": created, "created_by": "fixture", "expires_at": None, "last_used_at": None,
        })


async def migrate(rr):
    import asyncpg
    conn = await asyncpg.connect(PG)
    try:
        for path in sorted((rr / "migrations").glob("*.sql")):
            await conn.execute(path.read_text())
    finally:
        await conn.close()


def start_tls_edge(cert, key):
    """Disposable TLS termination only; preserve actual Next route and caller key."""
    class Handler(BaseHTTPRequestHandler):
        def forward(self):
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length) if length else None
            headers = {name: self.headers[name] for name in ("X-API-Key", "Content-Type", "Accept")
                       if name in self.headers}
            connection = http.client.HTTPConnection("127.0.0.1", RR_WEB_PORT, timeout=60)
            try:
                connection.request(self.command, self.path, body=body, headers=headers)
                response = connection.getresponse()
                data = response.read()
                self.send_response(response.status)
                for name in ("Content-Type", "Cache-Control", "Content-Encoding"):
                    value = response.getheader(name)
                    if value is not None:
                        self.send_header(name, value)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            finally:
                connection.close()

        do_GET = forward
        do_POST = forward

        def log_message(self, *_):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 18446), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=str(cert), keyfile=str(key))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def run(backend, rr, temp):
    cert, tls_key, public, signer = create_identity_fixture(temp)
    # The disposable runner trusts only its synthetic CA in addition to default roots.
    ca = Path(certifi.where())
    original_ca = ca.read_bytes()
    ca.write_bytes(original_ca + b"\n" + cert.read_bytes())
    db_path = temp / "serviceops.sqlite"
    seed_so(db_path)
    asyncio.run(migrate(rr))
    mongo = MongoClient(MONGO, serverSelectionTimeoutMS=5000)
    db = mongo.get_default_database()
    assert not db.list_collection_names()
    provisioner, wrong, platform = (secrets.token_hex(32) for _ in range(3))
    seed_core(db, provisioner, wrong)
    fernet = Fernet.generate_key().decode()
    children = []
    edge = None

    def launch(args, cwd, **env):
        process = subprocess.Popen([sys.executable, *args], cwd=cwd,
                                   env=dict(os.environ, SSL_CERT_FILE=str(ca), NO_PROXY="127.0.0.1,localhost", **env))
        children.append(process)
        return process

    def tls(port):
        return ["--host", "127.0.0.1", "--port", str(port),
                "--ssl-certfile", str(cert), "--ssl-keyfile", str(tls_key), "--no-access-log"]

    try:
        launch(["-m", "uvicorn", "app.main:app", "--lifespan", "off", *tls(18445)],
               backend, API_KEY=platform, MONGODB_URL=MONGO, DIP_RATE_LIMIT_WRITE="300", DIP_RATE_LIMIT_READ="300")
        with httpx.Client(verify=str(ca), timeout=1, trust_env=False) as client:
            wait_http(client, CORE+"/health", children[-1])
        rr_read = json.dumps([{"key_sha256": hashlib.sha256(wrong.encode()).hexdigest(),
                              "organization_id":"standalone-fixture","scopes":["decisions:read"]}])
        launch(["-m","uvicorn","rr_server:create_qa_app","--factory","--host","127.0.0.1",
                "--port",str(RR_API_PORT),"--no-access-log"], rr,
               RR_QA_ONLY="1", RAILWAY_ENVIRONMENT_NAME="qa", RR_TEST_POSTGRES_DSN=PG,
               RR_READ_CREDENTIALS_JSON=rr_read, RR_QDIP_GATEWAY_URL=CORE)
        with httpx.Client(timeout=1, trust_env=False) as client:
            wait_http(client, f"http://127.0.0.1:{RR_API_PORT}/healthz", children[-1])
        web_dir = rr / "web" / ".next" / "standalone"
        web = subprocess.Popen(["node", "server.js"], cwd=web_dir,
                               env={**os.environ, "HOSTNAME":"127.0.0.1", "PORT":str(RR_WEB_PORT),
                                    "NODE_ENV":"production"})
        children.append(web)
        with httpx.Client(timeout=1, trust_env=False) as client:
            wait_http(client, f"http://127.0.0.1:{RR_WEB_PORT}/healthz", web)
        edge = start_tls_edge(cert, tls_key)
        with httpx.Client(verify=str(ca), timeout=3, trust_env=False) as client:
            wait_http(client, RR+"/healthz", web)
            assert client.get(RR+RR_PATH+"authorization").status_code == 401
            assert client.get(RR+RR_PATH+"unknown").status_code == 404
            assert client.get(RR+"/api/v1/readiness-recovery/executions").status_code == 404
        print("SO_RR_ACTUAL_WEB_INGRESS=PASS",flush=True)
        launch([str(Path(__file__).resolve()), "--serve-so"], Path.cwd(),
               E2E_JWT_PUBLIC=str(public), SERVICEOPS_DB_PATH=str(db_path), SERVICEOPS_OIDC_ISSUER=ISSUER,
               SERVICEOPS_OIDC_AUDIENCE=PROJECT, SERVICEOPS_OIDC_CLIENT_ID="fixture-client",
               SERVICEOPS_RR_BASE_URL=RR, SERVICEOPS_QDIP_GATEWAY_URL=CORE,
               SERVICEOPS_RR_PROVISIONER_KEY=provisioner, SERVICEOPS_SECRET_KEY=fernet)
        with httpx.Client(verify=str(ca), timeout=1, trust_env=False) as client:
            wait_http(client, SO+"/health", children[-1])

        def headers(name, org=None, client_id="fixture-client"):
            now = int(time.time())
            claims = {"iss":ISSUER,"aud":PROJECT,"sub":"subject-"+name,"iat":now,"exp":now+600}
            if client_id is not None:
                claims["client_id"] = client_id
            return {"Authorization":"Bearer "+jwt.encode(claims,signer,algorithm="RS256"),
                    "X-Organization-ID":org or "tenant-"+name}

        def managed(name):
            with sqlite3.connect(db_path) as conn:
                ciphertext, = conn.execute("SELECT credential FROM module_settings WHERE organization_id=? AND module='rr'",
                                           ("tenant-"+name,)).fetchone()
            return json.loads(Fernet(fernet.encode()).decrypt(ciphertext.encode()).decode().split(":",1)[1])

        with httpx.Client(verify=str(ca),trust_env=False,timeout=60,follow_redirects=False) as client:
            def call(method,path,body=None,name="a",status=200):
                response=client.request(method,SO+"/api/v1"+path,headers=headers(name),json=body)
                if response.status_code!=status:
                    # Emit only caller source line, HTTP status and fixed machine codes.
                    print(f"SO_RR_HTTP_FAILURE={sys._getframe(1).f_lineno}:{response.status_code}:{status}",flush=True)
                    try:
                        detail=response.json()
                        code=detail.get("code") or detail.get("error")
                        if isinstance(code,dict):
                            code=code.get("code")
                        if isinstance(code,str) and code.isascii() and code.replace("_","").isalnum() and len(code)<=80:
                            print("SO_RR_ERROR_CODE="+code,flush=True)
                    except (ValueError,AttributeError):
                        pass
                assert response.status_code==status, f"{method} {path}: {response.status_code} != {status}"
                return response.json() if response.content else None

            for invalid_client in (None, "foreign-client"):
                denied = client.post(SO+"/api/v1/modules/rr/connect", headers=headers("a", client_id=invalid_client), json={"options":{}})
                assert denied.status_code == 403
            print("SO_RR_BROWSER_CLIENT_ISOLATION=PASS", flush=True)
            for name in ("a","b"):
                call("POST","/modules/rr/connect",{"options":{}},name=name,status=204)
            ka,kb=managed("a"),managed("b")
            assert ka["key"]!=kb["key"] and ka["key_id"]!=kb["key_id"]
            for key, expected in ((ka["key"],200),(kb["key"],200),(wrong,403),(provisioner,403)):
                assert client.get(RR+RR_PATH+"authorization",headers={"X-API-Key":key}).status_code==expected
            assert client.get(RR+RR_PATH+"authorization").status_code==401
            print("SO_RR_KEYS=PASS",flush=True)

            def put(sku,units,name="a"):
                return call("PUT","/inventory/"+sku,{"name":sku,"unit":"pcs","on_hand":units,"lead_time_days":2,
                            "expected_revision":0,"key":secrets.token_hex(12)},name=name)
            items={s:put(s,n) for s,n in (("primary",0),("alternate",2))}
            put("alternate",99,"b")
            day=datetime.now(timezone.utc).date()
            csv="sku,day,units\n"+"".join(f"{sku},{day-timedelta(days=i)},2\n" for sku in items for i in range(70,0,-1))
            imported=call("POST","/inventory/history/import-file",{"filename":"usage.csv",
                "content_base64":base64.b64encode(csv.encode()).decode(),
                "expected_revisions":{s:v["revision"] for s,v in items.items()}})
            assert all(v["inserted"]==70 for v in imported.values())
            assert call("GET","/inventory/primary/history")["history"][-1]["units"]==2
            call("GET","/inventory/primary/history",name="b",status=404)
            forecast=call("POST","/inventory/primary/rr-advice",{
                "expected_revision":imported["primary"]["revision"],
                "shortage_cost_cents_per_unit":100,"excess_cost_cents_per_unit":10})
            assert forecast["advisory"] and forecast["purchase_authorized"] is False
            record=db.org_api_keys.find_one({"id":ka["key_id"]})
            scope=hashlib.sha256(record["org_id"].encode()).hexdigest()[:24]
            artifact=forecast["artifact"]
            assert artifact["execution_id"]==scope+":"+artifact["request_payload"]["execution_id"]
            assert len(artifact["request_payload"]["history"])==70
            economic=call("POST","/inventory/primary/rr-advice",{
                "expected_revision":imported["primary"]["revision"],
                "shortage_cost_cents_per_unit":100,"excess_cost_cents_per_unit":10,
                "standard":{"lead_time_days":2,"unit_price_cents":50},
                "express":{"lead_time_days":1,"unit_price_cents":75}})
            assert economic["purchase_authorized"] is False
            decision=economic["artifact"]
            assert decision["execution_id"]==scope+":"+decision["request_payload"]["part"]["execution_id"]
            assert decision["request_payload"]["standard"]["unit_price_cents"]==50
            print("SO_RR_OBSERVED_HISTORY=PASS",flush=True)
            approval=call("PUT","/inventory/primary/substitutes/alternate",{
                "primary_units":1,"alternate_units":2,"priority":1,"cost_cents_per_lot":0,
                "compatibility":"Fixture compatible","expected_revision":imported["primary"]["revision"]})
            for order_id in ("order-a","fixed-a"):
                order=call("GET","/orders/"+order_id)
                task=order["tasks"][0]["id"]
                call("PUT",f"/orders/{order_id}/tasks/{task}/materials",{
                    "requirements":{"primary":1},"revision":order["revision"],"key":secrets.token_hex(12)})
            plan=call("POST","/inventory/rr-portfolio",{"deadline_days":0})
            assert plan["covered_tasks"]==1 and len(plan["uncovered"])==1
            assert plan["lines"][0]["selected_sku"]=="alternate"
            assert plan["lines"][0]["stock_units"]==2
            assert all(x["reserved"]==0 for x in call("GET","/inventory"))
            call("POST","/inventory/rr-portfolio/"+plan["proposal_id"]+"/apply",name="b",status=404)
            alternate=next(x for x in call("GET","/inventory") if x["sku"]=="alternate")
            call("PUT","/inventory/alternate",{"name":"alternate","unit":"pcs","on_hand":2,
                "lead_time_days":2,"expected_revision":alternate["revision"],"key":secrets.token_hex(12)})
            call("POST","/inventory/rr-portfolio/"+plan["proposal_id"]+"/apply",status=409)
            assert all(x["reserved"]==0 for x in call("GET","/inventory"))
            plan=call("POST","/inventory/rr-portfolio",{"deadline_days":0})
            result=call("POST","/inventory/rr-portfolio/"+plan["proposal_id"]+"/apply")
            assert len(result["reserved_tasks"])==1
            assert call("POST","/inventory/rr-portfolio/"+plan["proposal_id"]+"/apply")==result
            assert next(x for x in call("GET","/inventory") if x["sku"]=="alternate")["available"]==0
            assert next(x for x in call("GET","/inventory",name="b") if x["sku"]=="alternate")["available"]==99
            remaining=call("POST","/inventory/rr-portfolio",{"deadline_days":0,
                            "offers":{"primary":{"buy_limit":1,"unit_price_cents":50,"lead_time_days":0}}})
            assert remaining["covered_tasks"]==1 and remaining["lines"][0]["purchase_units"]==1
            applied=call("POST","/inventory/rr-portfolio/"+remaining["proposal_id"]+"/apply")
            assert not applied["reserved_tasks"] and len(applied["pending_purchase"])==1
            print("SO_RR_PORTFOLIO=PASS",flush=True)
            call("POST","/modules/rr/disconnect",status=204)
            assert client.get(RR+RR_PATH+"authorization",headers={"X-API-Key":ka["key"]}).status_code in (401,403)
            assert client.get(RR+RR_PATH+"authorization",headers={"X-API-Key":kb["key"]}).status_code==200
            assert call("GET","/inventory")
            print("SO_RR_REVOCATION=PASS",flush=True)
    finally:
        if edge is not None:
            server, thread = edge
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
        for process in reversed(children):
            stop_serviceops(process)
        ca.write_bytes(original_ca)
        mongo.close()


if __name__=="__main__":
    if sys.argv[1:]==["--serve-so"]:
        run_so()
    else:
        assert os.environ.get("GITHUB_ACTIONS")=="true"
        try:
            with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as folder:
                run(Path(sys.argv[1]).resolve(),Path(sys.argv[2]).resolve(),Path(folder))
        except Exception as exc:
            frames=[f for f in traceback.extract_tb(exc.__traceback__)
                    if Path(f.filename).resolve()==Path(__file__).resolve()]
            if frames:
                print(f"SO_RR_FAILURE_LINE={frames[-1].lineno}",flush=True)
            print("SO_RR_FAILURE_TYPE="+type(exc).__name__,flush=True)
            raise
