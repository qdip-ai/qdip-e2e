"""AutoDev private services answer on IPv4 and on IPv6: isolated socket-level check.

Not an authentication test and not a Railway check. Runs the real listener
helper and the real request handlers of the permit issuer, the broker and the
publisher from the Core checkout under test, plus the verifier launcher's real
witness listener under Node, all on loopback and port 0. Nothing is mocked
except the broker's readiness flag and no secret, Mongo, GitHub or AI call is
made. It proves the socket behaviour and that each service's own request gates
still answer the same behind the new bind; it does NOT prove Railway's private
network, which only a deployment and its network flows can.

IPv6 is reported separately: a host without an IPv6 loopback prints
`..._IPV6=NOT_VERIFIED` (never PASS). Set QDIP_E2E_REQUIRE_IPV6=1 to make that
case exit BLOCKED (3), for use on a host that is expected to have IPv6.
"""
from __future__ import annotations

import errno
import http.client
import json
import os
import socket
import subprocess
import sys
import threading
from pathlib import Path
from unittest.mock import patch

ROOT = Path(os.environ.get("QDIP_E2E_CORE_ROOT", "")).resolve()
FAILED: list[str] = []
IPV6_UNVERIFIED = False


def check(name: str, condition: bool, detail: str = "") -> bool:
    print(("PASS " if condition else "FAIL ") + name + (" :: " + detail if detail and not condition else ""),
          flush=True)
    if not condition:
        FAILED.append(name)
    return bool(condition)


def has_ipv6_loopback() -> bool:
    if not socket.has_dualstack_ipv6():
        return False
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as probe:
            probe.bind(("::1", 0))
        return True
    except OSError:
        return False


def call(host: str, port: int, method: str, path: str, body: bytes | None = None,
         headers: dict | None = None) -> tuple[int, bytes]:
    conn = http.client.HTTPConnection(host, port, timeout=5)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        reply = conn.getresponse()
        return reply.status, reply.read()
    finally:
        conn.close()


class Running:
    def __init__(self, server):
        self.server = server
        self.port = server.server_port
        self.thread = threading.Thread(target=server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.thread.join(4)
        self.server.server_close()


def probe_service(label: str, start, route: str, valid, negatives, ipv6: bool):
    """One service on the real helper: IPv4, IPv6, IPv4-only fallback, own gates."""
    global IPV6_UNVERIFIED
    running = start(dual=True)
    try:
        family = running.server.address_family
        check(f"{label}: listener is dual-stack where the host supports it",
              family == (socket.AF_INET6 if socket.has_dualstack_ipv6() else socket.AF_INET))
        status, raw = call("127.0.0.1", running.port, "GET", route)
        ok4 = status == 200 and valid(json.loads(raw))
        check(f"{label}: IPv4 answers {route}", ok4, f"{status} {raw[:80]!r}")
        print(f"AUTODEV_PRIVATE_LISTENER_{label.upper()}_IPV4=" + ("PASS" if ok4 else "FAIL"), flush=True)
        if ipv6:
            status6, raw6 = call("::1", running.port, "GET", route)
            ok6 = status6 == 200 and valid(json.loads(raw6)) and json.loads(raw6) == json.loads(raw)
            check(f"{label}: IPv6 answers {route} with the same body as IPv4", ok6, f"{status6} {raw6[:80]!r}")
            print(f"AUTODEV_PRIVATE_LISTENER_{label.upper()}_IPV6=" + ("PASS" if ok6 else "FAIL"), flush=True)
        else:
            IPV6_UNVERIFIED = True
            print(f"AUTODEV_PRIVATE_LISTENER_{label.upper()}_IPV6=NOT_VERIFIED (no IPv6 loopback on this host)",
                  flush=True)
        for name, method, path, body, headers, want in negatives:
            got = call("127.0.0.1", running.port, method, path, body, headers)[0]
            check(f"{label}: {name} (own gate unchanged: {want})", got == want, f"got {got}")
            if ipv6:
                got6 = call("::1", running.port, method, path, body, headers)[0]
                check(f"{label}: {name} over IPv6 (own gate unchanged: {want})", got6 == want, f"got {got6}")
    finally:
        running.close()
    # The previous behaviour must survive on a host that cannot do IPv6.
    fallback = start(dual=False)
    try:
        check(f"{label}: IPv4-only fallback binds 0.0.0.0",
              fallback.server.address_family == socket.AF_INET)
        status, raw = call("127.0.0.1", fallback.port, "GET", route)
        ok = status == 200 and valid(json.loads(raw))
        check(f"{label}: IPv4-only fallback answers {route}", ok, f"{status}")
        print(f"AUTODEV_PRIVATE_LISTENER_{label.upper()}_IPV4_FALLBACK=" + ("PASS" if ok else "FAIL"),
              flush=True)
    finally:
        fallback.close()


def probe_launcher(ipv6: bool):
    """The launcher's real witness listener, started by Node from the Core checkout."""
    global IPV6_UNVERIFIED
    program = (
        'const {startWitness}=await import(process.argv[1]);'
        'const env={AUTODEV_PERMIT_ISOLATION_WITNESS_KEY_HEX:"a".repeat(64),'
        'AUTODEV_BROKER_WITNESS_SHA:"b".repeat(40),'
        'RAILWAY_PROJECT_ID:"11111111-1111-1111-1111-111111111111",'
        'RAILWAY_ENVIRONMENT_ID:"22222222-2222-2222-2222-222222222222",'
        'AUTODEV_BROKER_WITNESS_SERVICE_ID:"33333333-3333-3333-3333-333333333333"};'
        'const s=startWitness(env,["qdip-ai/qdip-core"],0);'
        's.once("listening",()=>console.log(JSON.stringify({port:s.address().port,family:s.address().family})));'
        'process.stdin.resume();process.stdin.on("end",()=>s.close(()=>process.exit(0)));'
    )
    module = (ROOT / "scripts/autodev/broker_isolation_witness.mjs").as_uri()
    proc = subprocess.Popen(["node", "--input-type=module", "-e", program, module],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        line = proc.stdout.readline()
        info = json.loads(line)
        check("launcher: witness listener is dual-stack where the host supports it",
              info["family"] == ("IPv6" if ipv6 else "IPv4"), json.dumps(info))
        status, raw = call("127.0.0.1", info["port"], "GET", "/healthz")
        ok4 = status == 200 and json.loads(raw) == {"status": "alive"}
        check("launcher: IPv4 answers /healthz", ok4, f"{status}")
        print("AUTODEV_PRIVATE_LISTENER_LAUNCHER_IPV4=" + ("PASS" if ok4 else "FAIL"), flush=True)
        if ipv6:
            status6, raw6 = call("::1", info["port"], "GET", "/healthz")
            ok6 = status6 == 200 and json.loads(raw6) == {"status": "alive"}
            check("launcher: IPv6 answers /healthz", ok6, f"{status6}")
            print("AUTODEV_PRIVATE_LISTENER_LAUNCHER_IPV6=" + ("PASS" if ok6 else "FAIL"), flush=True)
        else:
            IPV6_UNVERIFIED = True
            print("AUTODEV_PRIVATE_LISTENER_LAUNCHER_IPV6=NOT_VERIFIED (no IPv6 loopback on this host)",
                  flush=True)
        # The witness refuses an unsigned request exactly as before.
        for host in ("127.0.0.1",) + (("::1",) if ipv6 else ()):
            got = call(host, info["port"], "POST", "/v1/isolation-witness", b"{}",
                       {"Content-Type": "application/json"})[0]
            check(f"launcher: unsigned witness request refused over {host} (own gate unchanged: 400)", got == 400,
                  f"got {got}")
            got = call(host, info["port"], "GET", "/v1/isolation-witness")[0]
            check(f"launcher: wrong method refused over {host} (own gate unchanged: 404)", got == 404, f"got {got}")
    finally:
        try:
            proc.stdin.close()
            proc.wait(timeout=5)
        except (OSError, subprocess.SubprocessError):
            proc.kill()


def main() -> int:
    if not (ROOT / "scripts/autodev/private_listener.py").is_file():
        print("BLOCKED: QDIP_E2E_CORE_ROOT must reference a Core checkout that has the dual-stack "
              "private listener (needs Core with qdip-core#870)")
        return 3
    sys.path.insert(0, str(ROOT))
    from scripts.autodev import copilot_broker_service as broker
    from scripts.autodev import generic_permit_service as issuer
    from scripts.autodev import github_publisher_service as publisher
    from scripts.autodev.private_listener import make_private_server

    ipv6 = has_ipv6_loopback()
    sha = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True,
                         timeout=10, check=False).stdout.strip()
    print("AUTODEV_PRIVATE_LISTENER_CORE_SHA=" + (sha or "UNKNOWN"), flush=True)
    print("AUTODEV_PRIVATE_LISTENER_HOST_IPV6_LOOPBACK=" + ("YES" if ipv6 else "NO"), flush=True)

    def starter(handler):
        def start(dual):
            with patch("socket.has_dualstack_ipv6", return_value=dual and socket.has_dualstack_ipv6()):
                return Running(make_private_server(0, handler))
        return start

    # Real helper + the issuer's real handler (its own make_health_server wrapper).
    def start_issuer(dual):
        with patch("socket.has_dualstack_ipv6", return_value=dual and socket.has_dualstack_ipv6()):
            return Running(issuer.make_health_server(0))

    probe_service("issuer", start_issuer, "/healthz",
                  lambda body: body.get("component") == "autodev-generic-permit-issuer",
                  [("unknown route", "GET", "/v1/unknown", None, None, 404)], ipv6)

    with patch.object(broker, "dispatch_ready", return_value=False):
        probe_service("broker", starter(broker.BrokerHandler), "/health",
                      lambda body: body == {"status": "alive", "generation_enabled": False},
                      [("unknown route", "GET", "/v1/nope", None, None, 404),
                       ("generation stays disabled without a grant", "POST", "/v1/generate", b'{"x":1}',
                        {"Content-Type": "application/json"}, 403)], ipv6)
    probe_service("publisher", starter(publisher.PublisherHandler), "/health",
                  lambda body: body == {"status": "alive"},
                  [("unknown route", "GET", "/v1/nope", None, None, 404),
                   ("invalid repository refused", "GET", "/v1/repository-ready/..%2Fx", None, None, 400)], ipv6)
    probe_launcher(ipv6)

    holder = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    holder.bind(("0.0.0.0", 0))
    holder.listen(1)
    try:
        refused = False
        try:
            make_private_server(holder.getsockname()[1], broker.BrokerHandler).server_close()
        except OSError as error:
            refused = error.errno == errno.EADDRINUSE
        check("a busy port is an error, never hidden by the IPv4 fallback", refused)
    finally:
        holder.close()

    print("AUTODEV_PRIVATE_LISTENER_CHECKS_FAILED=%d" % len(FAILED))
    for name in FAILED:
        print("FAILED:", name)
    if FAILED:
        print("AUTODEV_PRIVATE_LISTENER=FAIL")
        return 1
    if IPV6_UNVERIFIED:
        print("AUTODEV_PRIVATE_LISTENER_IPV6=NOT_VERIFIED")
        print("AUTODEV_PRIVATE_LISTENER=PASS_IPV4_ONLY")
        return 3 if os.environ.get("QDIP_E2E_REQUIRE_IPV6") == "1" else 0
    print("AUTODEV_PRIVATE_LISTENER_IPV6=PASS")
    print("AUTODEV_PRIVATE_LISTENER=PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
