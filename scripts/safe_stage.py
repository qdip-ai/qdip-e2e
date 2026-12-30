"""Run private-source build/test commands without exposing raw output publicly.

Raw subprocess stdout/stderr stays in the ephemeral hosted runner's private temp
directory and is NEVER uploaded. Prints only an allowlisted stage status.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

ALLOWED = {
    "backend-install", "mongodb-integration", "mongodb-recovery",
    "backend-start", "backend-http", "rr-plugin-http", "backend-restart", "backend-restart-verify",
    "observatory-install", "observatory-lint", "observatory-typecheck",
    "observatory-unit", "observatory-build", "browser-install", "browser-e2e",
    "sdk-install", "sdk-admission-restart", "sdk-admission", "sdk-e2e", "sdk-negative", "sdk383-fenced-revoke", "rr-auth-revocation", "test-report",
    "rr-actor-unit", "rr-actor-ruff", "core-quality", "observatory-format", "rr-replay-load",
    "serviceops-install", "serviceops-worker-install", "mcp-build", "serviceops-mcp-e2e",
    "serviceops-mcp-regression", "serviceops-web-build",
    "serviceops-web-install", "serviceops-web-test",
    "serviceops-fe-e2e",
    "rr-serviceops-install", "serviceops-rr-regression", "serviceops-rr-e2e", "rr-stateless-e2e", "rr-serviceops-web-build",
    "ro-ingress-image", "ro-worker-image", "ro-edge-image", "ro-road-graph", "serviceops-ro-e2e",
    "ro-national-graph", "ro-national-geocoder", "ro-geocoder-download", "ro-prepared-runtime", "ro-prepared-index-ready", "ro-release-assembly-regression",
    "serviceops-ro-startup", "ro-provisioner-image", "ro-provisioner-bootstrap", "ro-depot-worker-regression", "serviceops-ro-regression", "serviceops-ro-field-regression",
}

_OSM_PROGRESS = re.compile(
    r"^(?:#\d+ \d+(?:\.\d+)? )?"
    r"(QDIP_OSM_(?:DOWNLOAD_START|INDEX_START|INDEX_PASS)="
    r"(?:warsaw|berlin|kyiv|krakow|poland)|"
    r"QDIP_OSM_TRANSFER=(?:warsaw|berlin|kyiv|krakow|poland)"
    r" attempt=[0-9]{1,2} bytes=[0-9]{1,12} curl=[0-9]{1,3} http=[0-9]{3}|"
    r"QDIP_OSM_VERIFIED=(?:warsaw|berlin|kyiv|krakow|poland) bytes=[0-9]{1,12}|"
    r"QDIP_OSM_CHECKSUM_ATTEMPT=(?:warsaw|berlin|kyiv|krakow|poland)"
    r" attempt=[0-9]{1,2} curl=[0-9]{1,3} http=[0-9]{3}|"
    r"QDIP_OSM_CHECKSUM_ERROR=(?:warsaw|berlin|kyiv|krakow|poland) curl=[0-9]{1,3})$"
)


def run_geocoder_build(command: list[str], cwd: str, path: Path, timeout: int) -> int:
    """Keep raw build logs private; emit only complete allowlisted progress lines."""
    deadline = time.monotonic() + timeout
    with path.open("wb") as log, subprocess.Popen(
        command, cwd=cwd, stdout=log, stderr=subprocess.STDOUT,
        env=os.environ.copy(),
    ) as process, path.open("r", encoding="utf-8", errors="replace") as reader:
        def drain() -> None:
            while True:
                offset = reader.tell()
                line = reader.readline()
                if not line.endswith("\n"):
                    reader.seek(offset)
                    return
                match = _OSM_PROGRESS.fullmatch(line.rstrip("\r\n"))
                if match:
                    print(match.group(1), flush=True)

        while process.poll() is None:
            drain()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                process.kill()
                process.wait()
                drain()
                raise subprocess.TimeoutExpired(command, timeout)
            try:
                process.wait(timeout=min(10, remaining))
            except subprocess.TimeoutExpired:
                continue
        drain()
        return process.returncode


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("stage", choices=sorted(ALLOWED))
    parser.add_argument("--timeout", type=int, default=600)
    parser.add_argument("--cwd", default=".")
    parser.add_argument("--output", default="")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.command
    if command[:1] == ["--"]:
        command = command[1:]
    # Country-scale offline imports need a larger bounded budget than city fixtures.
    max_timeout = 5400 if args.stage in {"ro-national-graph", "ro-national-geocoder", "ro-geocoder-download"} else 1800
    if not command or args.timeout < 1 or args.timeout > max_timeout:
        return 2
    temp = os.environ.get("RUNNER_TEMP")
    if not temp or os.environ.get("GITHUB_ACTIONS") != "true":
        print("SAFE_STAGE=REJECTED", file=sys.stderr)
        return 2
    path = Path(temp) / f"qdip-{args.stage}.log"
    try:
        if args.stage in {"ro-national-geocoder", "ro-geocoder-download"}:
            returncode = run_geocoder_build(command, args.cwd, path, args.timeout)
        else:
            with path.open("wb") as log:
                completed = subprocess.run(
                    command,
                    cwd=args.cwd,
                    stdout=log,
                    stderr=subprocess.STDOUT,
                    timeout=args.timeout,
                    check=False,
                    env=os.environ.copy(),
                )
            returncode = completed.returncode
        status = "PASS" if returncode == 0 else "FAIL"
    except subprocess.TimeoutExpired:
        status = "TIMEOUT"
    except (OSError, ValueError):
        status = "INFRA_FAIL"
    if args.output:
        # Only the audited Chromium JSON result is copied into RUNNER_TEMP;
        # never upload it or echo its content to public Actions logs.
        try:
            if path.exists():
                Path(args.output).write_bytes(path.read_bytes())
        except OSError:
            status = "INFRA_FAIL"
    if args.stage == "rr-stateless-e2e" and path.exists():
        source = path.read_text(encoding="utf-8", errors="replace")
        for marker in ("SCHEDULING", "ECONOMIC", "SCENARIO", "DENIALS", "RESTART_REPLAY"):
            evidence = f"RR_STATELESS_{marker}=PASS"
            if source.splitlines().count(evidence) == 1:
                print(evidence)
            elif status == "PASS":
                status = "FAIL"
    if args.stage == "serviceops-fe-e2e" and path.exists():
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        for marker in ("REAL_MODEL", "TENANT_ARTIFACTS", "API_ISOLATION", "STALE_AND_MISBOUND_FEED", "NO_MUTATION"):
            evidence = f"SO_FE_{marker}=PASS"
            if lines.count(evidence) == 1:
                print(evidence)
            elif status == "PASS":
                status = "FAIL"
        for line in lines:
            if re.fullmatch(r"SO_FE_FAILURE_LINE=[0-9]{1,5}|SO_FE_FAILURE_TYPE=[A-Za-z_][A-Za-z0-9_]{0,80}", line):
                print(line)
    if args.stage == "serviceops-rr-e2e" and path.exists():
        source = path.read_text(encoding="utf-8", errors="replace")
        for line in source.splitlines():
            if re.fullmatch(r"SO_RR_(?:ACTUAL_WEB_INGRESS|KEYS|OBSERVED_HISTORY|PORTFOLIO|REVOCATION)=PASS|SO_RR_FAILURE_LINE=[0-9]{1,5}|SO_RR_FAILURE_TYPE=[A-Za-z_][A-Za-z0-9_]{0,80}|SO_RR_HTTP_FAILURE=[0-9]{1,5}:[1-5][0-9]{2}:[1-5][0-9]{2}|SO_RR_ERROR_CODE=[A-Za-z0-9_]{1,80}", line):
                print(line)
        if status == "PASS" and source.splitlines().count("SO_RR_ACTUAL_WEB_INGRESS=PASS") != 1:
            status = "FAIL"
            print("SO_RR_WEB_INGRESS_EVIDENCE=FAIL")
    if args.stage == "mongodb-recovery" and status == "PASS":
        # This specific runner restores only an invented database on a loopback
        # native Mongo replica. Publish bounded numbers/statuses, never the
        # private backup, signing keys, application stdout or stack traces.
        source = path.read_text(encoding="utf-8", errors="replace")
        rto_values = re.findall(
            r"^RR_NATIVE_DISPOSABLE_RESTORE_RTO_MS=([0-9]{1,9})$",
            source,
            flags=re.MULTILINE,
        )
        accepted = (
            len(rto_values) == 1
            and source.count(
                "RR_NATIVE_DISPOSABLE_RPO_LOST_RECORDS=0 "
                "(fixed synthetic five-collection fixture only)"
            ) == 1
            and "RR_RECOVERY_ECONOMIC_HMAC_TAMPER=PASS" in source
            and "RR_NATIVE_REAL_BACKUP_RESTORE=PASS " in source
        )
        if not accepted:
            # No silent scope-limited PASS if RTO/RPO or HMAC drill metrics
            # disappear, become ambiguous, or are not independently verified.
            status = "FAIL"
            print("QDIP_RECOVERY_METRICS=FAIL")
        else:
            print("RR_DISPOSABLE_RESTORE_RTO_MS=" + rto_values[0])
            print("RR_DISPOSABLE_RPO_LOST_RECORDS=0")
            print("RR_DISPOSABLE_HMAC_ARCHIVE_INTEGRITY=PASS")
            print("QDIP_RECOVERY_METRICS=PASS")
    if args.stage == "rr-replay-load" and status == "PASS":
        # Backend raw output remains local. Only bounded synthetic replay
        # latency and successful read count may leave this runner.
        source = path.read_text(encoding="utf-8", errors="replace")
        p95 = re.findall(
            r"^RR_LOAD_P95_MS=([0-9]{1,8}\.[0-9]{2})$",
            source,
            flags=re.MULTILINE,
        )
        accepted = (
            len(p95) == 1
            and source.count("RR_LOAD_REQUESTS=40 CONCURRENCY=4") == 1
            and source.count("RR_LOAD_NON_200=0") == 1
            and source.count(
                "RR_LOAD_RESULT=MEASURED (SLO acceptance must be decided separately)"
            ) == 1
        )
        if not accepted:
            status = "FAIL"
            print("RR_REPLAY_LATENCY_EVIDENCE=FAIL")
        else:
            print("RR_SYNTHETIC_REPLAY_REQUESTS=40")
            print("RR_SYNTHETIC_REPLAY_CONCURRENCY=4")
            print("RR_SYNTHETIC_REPLAY_NON_200=0")
            print("RR_SYNTHETIC_REPLAY_P95_MS=" + p95[0])
            print("RR_REPLAY_LATENCY_EVIDENCE=MEASURED_NOT_SLO")
    # Separate sanitized phase ledger for final TEST_FAIL vs INFRA_FAIL status.
    with (Path(temp) / "qdip-stage-results.jsonl").open("a", encoding="utf-8") as out:
        out.write(json.dumps({"stage": args.stage, "status": status}) + chr(10))
    if args.stage in {"ro-ingress-image", "ro-road-graph", "ro-national-graph",
                      "ro-national-geocoder", "ro-geocoder-download", "ro-depot-worker-regression"} and status != "PASS" and path.exists():
        # Fixed diagnostic categories only. No private code, paths, raw logs or secrets.
        source = path.read_text(encoding="utf-8", errors="replace")
        categories = (
            (r"sha256sum: WARNING|\.whl: FAILED|checksum mismatch", "ARTIFACT_DIGEST"),
            (r"InvalidWheel|invalid wheel|BadZipFile", "ARTIFACT_FORMAT"),
            (r"ERROR: Cannot install|ResolutionImpossible|No matching distribution", "DEPENDENCIES"),
            (r"Found [1-9][0-9]* errors?\.", "LINT"),
            (r"FAILED .*::test_ready_probes_real_worker_and_auth_store_without_exposing_inputs", "GRAPH_READINESS_TEST"),
            (r"FAILED .*::test_new_wheel_and_legacy_serialization", "SDK_VERSION_TEST"),
            (r"FAILED .*::test_depot_resolution_requires_address_scope_and_preserves_tenant", "DEPOT_AUTH_TEST"),
            (r"FAILED .*::test_country_lookup|FAILED .*::test_national_depot_beyond_warsaw_radius", "NATIONAL_LOOKUP_TEST"),
            (r"FAILED .*::test_", "PYTEST_ASSERTION"),
            (r"ERROR collecting|ImportError|ModuleNotFoundError", "IMPORT"),
            (r"no space left on device", "DISK"),
            (r"exit code: 137|Killed|Cannot allocate memory|bad_alloc", "MEMORY"),
            (r"curl: \([0-9]+\)|QDIP_OSM_CHECKSUM_ERROR=|OSM_TRANSFER_(?:STALLED|FATAL|ATTEMPTS_EXHAUSTED)", "DATA_DOWNLOAD"),
        )
        observed = [code for pattern, code in categories if re.search(pattern, source, re.I)]
        # Numeric curl evidence only; never output the URL, headers or raw logs.
        curl_codes = re.findall(r"curl: \(([0-9]{1,3})\)", source)
        http_codes = re.findall(r"requested URL returned error: ([1-5][0-9]{2})\b", source)
        if curl_codes:
            print("QDIP_RO_CURL_CODES=" + ",".join(sorted(set(curl_codes))))
        if http_codes:
            print("QDIP_RO_HTTP_CODES=" + ",".join(sorted(set(http_codes))))
        if status == "TIMEOUT":
            observed.append("TIMEOUT")
        print("QDIP_RO_FAILURE_CATEGORY=" + (",".join(observed) if observed else "UNKNOWN"))
    if args.stage == "ro-national-geocoder" and status == "PASS":
        source = path.read_text(encoding="utf-8", errors="replace")
        # Only aggregate counts from the real index qualification may leave the runner.
        markers = re.findall(r"\{\x27marker\x27: \x27QDIP_POLAND_GEOCODER_INDEX_PASS\x27, \x27indexed_points\x27: ([0-9]{1,10}), \x27indexed_localities\x27: ([0-9]{1,8}), \x27self_lookup_sample\x27: ([0-9]{1,4}), \x27actual_customer_coverage_measured\x27: False\}", source)
        if len(markers) != 1 or any(int(v) < limit for v, limit in zip(markers[0], (100000, 1000, 100))):
            status = "FAIL"
        else:
            points, localities, sample = markers[0]
            print("QDIP_POLAND_GEOCODER_INDEX_PASS")
            print(f"QDIP_POLAND_GEOCODER_POINTS={points} LOCALITIES={localities} SAMPLE={sample}")
    if args.stage == "core-quality" and status != "PASS" and path.exists():
        # Core's canonical quality entrypoint prints only the selected command
        # before running it. Public evidence may name its fixed category, never
        # relay private Ruff/mypy/pytest output, test names, traceback or paths.
        source = path.read_text(encoding="utf-8", errors="replace")
        categories = (
            (r"^\$ .* -m ruff check \.$", "RUFF"),
            (r"^\$ .* -m mypy app$", "MYPY_APP"),
            (r"^\$ .* -m mypy tests$", "MYPY_TESTS"),
            (r"^\$ .* -m pytest$", "PYTEST"),
            (r"^\$ .* -m app\.runtime\.freeze_evidence$", "FREEZE"),
        )
        last = "UNKNOWN"
        positions = [
            (match.start(), label)
            for pattern, label in categories
            for match in re.finditer(pattern, source, flags=re.MULTILINE)
        ]
        if positions:
            last = max(positions, key=lambda item: item[0])[1]
        print("QDIP_CORE_QUALITY_FAILED_PHASE=" + last)
        if last == "RUFF":
            # An ordinal over the ephemeral private checkout lets the owner's
            # authorized GitHub reader resolve affected files out of band.
            # Never emit private paths, source lines, content or raw errors.
            candidates = sorted(
                entry.as_posix()
                for entry in Path(".").rglob("*.py")
                if entry.is_file()
                and not any(part.startswith(".") for part in entry.parts)
            )
            by_path = {name.removeprefix("./"): i + 1 for i, name in enumerate(candidates)}
            print("QDIP_RUFF_FILE_INDEX_SIZE=" + str(len(candidates)))
            findings: set[tuple[int, str]] = set()
            lines = source.splitlines()
            for i, line in enumerate(lines):
                compact = re.match(
                    r"^([a-zA-Z0-9_./-]+\.py):\d+:\d+:\s+([A-Z][0-9]{3})\b",
                    line,
                )
                if compact:
                    index = by_path.get(compact.group(1).removeprefix("./"))
                    if index is not None:
                        findings.add((index, compact.group(2)))
                code = re.match(r"^([A-Z][0-9]{3})\b", line)
                if code:
                    for location in lines[i + 1 : i + 4]:
                        match = re.search(
                            r"--?>\s+([a-zA-Z0-9_./-]+\.py):\d+:\d+",
                            location,
                        )
                        if match:
                            index = by_path.get(match.group(1).removeprefix("./"))
                            if index is not None:
                                findings.add((index, code.group(1)))
                            break
            print("QDIP_RUFF_FINDING_COUNT=" + str(len(findings)))
            for index, code in sorted(findings)[:20]:
                print(f"QDIP_RUFF_FILE_ORDINAL={index} RULE={code}")
            if len(findings) > 20:
                print("QDIP_RUFF_FINDINGS_TRUNCATED=true")
    if args.stage == "mongodb-recovery" and status != "PASS" and path.exists():
        # Safe only for the synthetic hard-coded local RR restore verifier.
        # Never release unfiltered backend stderr or payloads into public Actions.
        source = path.read_text(encoding="utf-8", errors="replace")
        phases = re.findall(
            r"^RR_RECOVERY_PHASE=(SEED_START|BASE_SEED|ECONOMIC_SEED_OLD|"
            r"ECONOMIC_SEED_ROTATED|BASE_VERIFY|ECONOMIC_VERIFY|"
            r"VERIFY_START|TAMPER_START)$",
            source,
            flags=re.MULTILINE,
        )
        kinds = re.findall(
            r"^RR_RECOVERY_ERROR_CLASS=(ValidationError|TypeError|ValueError|"
            r"RuntimeError|ImportError|ModuleNotFoundError|AssertionError|"
            r"KeyError|AttributeError|OperationFailure|OTHER)$",
            source,
            flags=re.MULTILINE,
        )
        print("QDIP_RECOVERY_LAST_PHASE=" + (phases[-1] if phases else "UNKNOWN"))
        print("QDIP_RECOVERY_ERROR_CLASS=" + (kinds[-1] if kinds else "UNKNOWN"))
    if args.stage == "serviceops-mcp-e2e" and path.exists():
        # Only fixed labels from the synthetic independent scenario may leave
        # the private runner. Never print raw logs, exceptions or source.
        source = path.read_text(encoding="utf-8", errors="replace")
        phases = re.findall(r"^SO_MCP_PHASE=(CONSENT_(?:LEGACY_LAPSED|NOT_PLATFORM_OWNER|BOUNDED|UNTIL_REVOKED|MALFORMED|REVOKED)|MONGO_SEEDED|SQLITE_SEEDED|CORE_READY|SO_READY|WORKER_ADMITTED|READ_ONLY_KERNEL_PREVIEW|SETUP_METADATA_READY|SETUP_PUBLIC_PARAMETERS|ACTIVATION|PAID_PLAN|PROTOCOL_ALLOW|PROTOCOL_DENY|PRO_WORKER_TRIAL|PRO_WORKER_EXPIRED_TRIAL|PRO_WORKER_START|PRO_WORKER_BUSINESS|PRO_WORKER_EXPIRED_PRO|PRO_WORKER_OFF|PRO_WORKER_PRO_OFF|PRO_WORKER_PRO|PRO_WORKER_REVOKED)$", source, re.MULTILINE)
        classes = re.findall(r"^SO_MCP_ERROR_CLASS=(AssertionError|RuntimeError|CalledProcessError|ImportError|ModuleNotFoundError|ValueError|TypeError|KeyError|OperationalError|CoreError|ConnectError|OTHER)$", source, re.MULTILINE)
        print("SO_MCP_LAST_PHASE=" + (phases[-1] if phases else "UNKNOWN"))
        operations = re.findall(r"^SO_MCP_OPERATION=(WORKLOAD_DENIED|WORKLOAD_RETURNED|PREVIEW_DENIED|PREVIEW_RETURNED)$", source, re.MULTILINE)
        codes = re.findall(r"^SO_MCP_TOOL_ERROR=(FORBIDDEN|UNAUTHORIZED|INCOMPATIBLE_VERSION|INVALID_REQUEST|OAUTH_SCOPE_REQUIRED|SDK_UNAVAILABLE|INTERNAL_ERROR)$", source, re.MULTILINE)
        print("SO_MCP_LAST_OPERATIONS=" + ",".join(operations[-2:]))
        print("SO_MCP_TOOL_ERRORS=" + ",".join(codes[-2:]))
        http_errors = re.findall(r"^SO_MCP_HTTP_ERROR=([1-5][0-9]{2}:(?:KERNEL_ERROR|KERNEL_UNREACHABLE|KERNEL_UNAUTHORIZED|KERNEL_NOT_CONFIGURED|KERNEL_RESULT_INVALID|KERNEL_RESULT_NOT_ACTIONABLE|PROPOSAL_TOO_LARGE|PROPOSAL_RATE_LIMITED|PROPOSAL_CONFLICT|PROPOSAL_IN_PROGRESS|PLAN_FEATURE_REQUIRED|PLAN_USAGE_LIMIT|FORBIDDEN|MCP_OWNER_ONLY|MCP_DELEGATION_DENIED|MCP_CONNECTION_DISABLED|MCP_CORE_UNAVAILABLE|UNKNOWN))$", source, re.MULTILINE)
        print("SO_MCP_HTTP_ERRORS=" + ",".join(http_errors[-4:]))
        assertions = re.findall(r"^SO_MCP_ASSERT=(GENERIC_DENIAL|COMPANY_LIST|SUMMARY|FOREIGN_SUMMARY|WORKLOAD_RESULT|PREVIEW_RESULT|PREVIEW_ORDER_IDS|PREVIEW_WORKER_DAY|PREVIEW_COMPLETE|FOREIGN_WORKLOAD|FOREIGN_PREVIEW|COMPLETE)$", source, re.MULTILINE)
        print("SO_MCP_LAST_ASSERT=" + (assertions[-1] if assertions else "UNKNOWN"))
        upstream = re.findall(r"^SO_MCP_((?:CORE_PRINCIPAL|KERNEL)_HTTP=[1-5][0-9]{2})$", source, re.MULTILINE)
        print("SO_MCP_UPSTREAM_HTTP=" + ",".join(upstream[-12:]))
        if status != "PASS":
            print("SO_MCP_ERROR_CLASS=" + (classes[-1] if classes else "UNKNOWN"))
            lines = re.findall(r"^SO_MCP_PUBLIC_TEST_LINE=([1-9][0-9]{0,3})$", source, re.MULTILINE)
            print("SO_MCP_PUBLIC_TEST_LINE=" + (lines[-1] if lines else "UNKNOWN"))
            js = re.findall(r"e2e-serviceops-customer\.mjs:([1-9][0-9]{0,3}):[0-9]+", source)
            print("SO_MCP_PUBLIC_JS_LINES=" + ",".join(sorted(set(js), key=int)))
            errors = re.findall(r"^SO_MCP_INVENTORY_ERROR=(FORBIDDEN|INVALID_REQUEST|INCOMPATIBLE_VERSION|INDETERMINATE|INTERNAL_ERROR|MCP_RATE_LIMITED|PLAN_USAGE_LIMIT|PLAN_FEATURE_REQUIRED|MCP_MANAGEMENT_DISABLED|REVISION_CONFLICT|INVALID_MATERIAL|INVALID_HISTORY|INSUFFICIENT_STOCK|MATERIALS_ALLOCATED|NOT_FOUND|INVALID_TRANSITION|UNKNOWN)$", source, re.MULTILINE)
            print("SO_MCP_INVENTORY_ERROR=" + (errors[-1] if errors else "UNKNOWN"))
        elif (source.count("SERVICEOPS_MCP_CUSTOMER_E2E=PASS") != 1
              or source.count("SERVICEOPS_MCP_SETUP_E2E=PASS") != 1):
            status = "FAIL"
        else:
            print("SERVICEOPS_MCP_CUSTOMER_E2E=PASS")
            print("SERVICEOPS_MCP_SETUP_E2E=PASS")
            consent = re.findall(r"^SERVICEOPS_MCP_CONSENT_E2E=(PASS|NOT_APPLICABLE)$", source, re.MULTILINE)
            print("SERVICEOPS_MCP_CONSENT_E2E=" + (consent[-1] if consent else "NOT_RUN"))
            if os.environ.get("SO_MCP_LIFECYCLE_E2E") == "1":
                markers = ("SO_MCP_LIFECYCLE_PROTOCOL=PASS", "SO_MCP_LIFECYCLE_PERSISTED=PASS",
                           "SO_MCP_CATALOG_PROTOCOL=PASS", "SO_MCP_CATALOG_PERSISTED=PASS",
                           "SO_MCP_WORKFLOW_PROTOCOL=PASS", "SO_MCP_WORKFLOW_PERSISTED=PASS",
                           "SO_MCP_REVENUE_PROTOCOL=PASS", "SO_MCP_REVENUE_PERSISTED=PASS",
                           "SO_MCP_PROFIT_PROTOCOL=PASS", "SO_MCP_PROFIT_PERSISTED=PASS",
                           "SO_MCP_INVENTORY_ASSETS_PROTOCOL=PASS", "SO_MCP_INVENTORY_ASSETS_PERSISTED=PASS",
                           "SO_MCP_OPERATIONS_PROTOCOL=PASS", "SO_MCP_OPERATIONS_PERSISTED=PASS",
                           "SO_MCP_SMART_RECOVERY=PASS", "SO_MCP_SMART_PRICING=PASS", "SO_MCP_SMART_UPSELL=PASS", "SO_MCP_SMART_DI_PERSISTED=PASS")
                if os.environ.get("SO_MCP_TASK_EXECUTION_E2E") == "1":
                    markers += ("SO_MCP_TASK_AWAITING_ACCEPTANCE=PASS",)
                if any(source.count(marker) != 1 for marker in markers):
                    status = "FAIL"
                else:
                    for marker in markers:
                        print(marker)
            if os.environ.get("SO_MCP_PRO_WORKER_E2E") == "1":
                markers = ("SO_MCP_PRO_WORKER_TRIAL=PASS", "SO_MCP_PRO_WORKER_EXPIRED_TRIAL=PASS",
                           "SO_MCP_PRO_WORKER_START=PASS", "SO_MCP_PRO_WORKER_BUSINESS=PASS",
                           "SO_MCP_PRO_WORKER_EXPIRED_PRO=PASS", "SO_MCP_PRO_WORKER_OFF=PASS",
                           "SO_MCP_PRO_WORKER_PRO_OFF=PASS",
                           "SO_MCP_PRO_WORKER_PRO=PASS", "SO_MCP_PRO_WORKER_REVOKED=PASS",
                           "SERVICEOPS_PRO_WORKER_MCP_E2E=PASS",
                           "SERVICEOPS_WORKER_LIVE_ZITADEL_AND_MOBILE=NOT_TESTED")
                if any(source.splitlines().count(marker) != 1 for marker in markers):
                    status = "FAIL"
                else:
                    for marker in markers:
                        print(marker)
    if args.stage in {"ro-provisioner-bootstrap", "serviceops-ro-e2e"} and path.exists():
        source = path.read_text(encoding="utf-8", errors="replace")
        phases = re.findall(r"^SO_RO_BOOTSTRAP_PHASE=(ORG|LEASE_ACQUIRE|LEASE_ASSERT|LEASE_RELEASE|LIST|ISSUE|AUTH_PROBE|REVOKE)$", source, re.MULTILINE)
        codes = re.findall(r"^SO_RO_BOOTSTRAP_HTTP=([1-5][0-9]{2}|UNKNOWN)$", source, re.MULTILINE)
        errors = re.findall(r"^SO_RO_BOOTSTRAP_ERROR=(POLICY_ATTESTATION|LEASE_ATTESTATION|ISSUE_RESPONSE|AUTH_RESPONSE|AMBIGUOUS|SEALED_METADATA|SEALED_DELIVERY|HTTP_OPERATION|OTHER)$", source, re.MULTILINE)
        print("SO_RO_BOOTSTRAP_PHASES=" + ",".join(phases[-18:]))
        if codes:
            print("SO_RO_BOOTSTRAP_HTTP_CODES=" + ",".join(codes[-4:]))
        if errors:
            print("SO_RO_BOOTSTRAP_ERROR=" + errors[-1])
        if args.stage == "ro-provisioner-bootstrap":
            if status == "PASS" and source.count("SO_RO_OPERATOR_BOOTSTRAP=PASS") == 1:
                print("SO_RO_OPERATOR_BOOTSTRAP=PASS")
            else:
                status = "FAIL"
    if args.stage == "serviceops-mcp-regression" and status != "PASS" and path.exists():
        if command[0] == "node":
            source = path.read_text(encoding="utf-8", errors="replace")
            lines = re.findall(r"serviceops-customer\.test\.mjs:([1-9][0-9]{0,3}):[0-9]+", source)
            print("SO_MCP_REGRESSION_JS_LINES=" + ",".join(sorted(set(lines), key=int)))
            print("SO_MCP_REGRESSION_HTTP_429=" + ("YES" if re.search(r"\b429\b", source) else "NO"))
        # Only known test identifiers, source line numbers and fixed status codes.
        source = path.read_text(encoding="utf-8", errors="replace")
        cases = re.findall(r"^(?:FAIL|ERROR): (test_[a-z0-9_]+) \((?:tests\.)?test_mcp_customer\.McpCustomerTests\.", source, re.MULTILINE)
        known = {"test_management_order_patch_requires_explicit_owner_consent_and_revision",
                 "test_management_order_lifecycle_uses_canonical_commands",
                 "test_management_catalog_commands_are_atomic_and_tenant_scoped",
                 "test_management_workflow_draft_publish_is_versioned_and_idempotent",
                 "test_management_revenue_respects_entitlement_and_exact_money",
                 "test_management_profit_options_and_preview_apply_preserve_commitments",
                 "test_management_inventory_and_assets_reuse_domain_transactions",
                 "test_route_preview_requires_live_customer_authorization_and_both_quotas",
                 "test_route_quota_reservation_is_atomic_across_connections",
                 "test_workload_and_assignment_preview_are_read_only_and_tenant_scoped",
                 "test_empty_assignment_preview_does_not_invoke_kernel",
                 "test_company_summary_is_authorized_from_live_core_identity",
                 "test_revocation_plan_and_live_token_denial",
                 "test_paid_period_ends_and_renews_without_new_oauth_session",
                 "test_connection_proof_is_current_owner_company_and_provider_specific",
                 "test_expired_plan_and_unconfigured_provider_block_status",
                 "test_setup_returns_only_registered_public_parameters_for_owner",
                 "test_setup_rejects_bad_metadata_and_ambiguous_clients"}
        lines = re.findall(r'File "[^"\n]*test_mcp_customer\.py", line ([1-9][0-9]{0,3})\b', source)
        http = re.findall(r"AssertionError: ([1-5][0-9]{2}) != ([1-5][0-9]{2})\s*:", source)
        print("SO_MCP_FAILED_CASES=" + ",".join(sorted(set(cases) & known)))
        print("SO_MCP_FAILED_LINES=" + ",".join(sorted(set(lines), key=int)))
        print("SO_MCP_HTTP_MISMATCH=" + ",".join(a + ":" + b for a,b in http))
    if args.stage == "serviceops-ro-field-regression" and status != "PASS" and path.exists():
        # Emit only allowlisted test names and source line numbers, never private tracebacks.
        source = path.read_text(encoding="utf-8", errors="replace")
        cases = re.findall(r"^(?:FAIL|ERROR): (test_(?:physical_graph_identity_respects_logical_city_and_digest|result_rejects_dropped_commitment_and_travel_violation|includes_unselected_commitment_and_duration|missing_window_foreign_order_and_unavailable_worker_fail_closed))\b", source, re.MULTILINE)
        lines = re.findall(r'File "[^"\n]*test_ro_field_schedule\.py", line ([1-9][0-9]{0,3})\b', source)
        classes = re.findall(r"^(?:[a-zA-Z0-9_.]+\.)?(AssertionError|CoreError|TypeError|ValueError|NameError|AttributeError|KeyError|ImportError|ModuleNotFoundError):", source, re.MULTILINE)
        print("SO_RO_FIELD_FAILED_CASES=" + ",".join(sorted(set(cases))))
        print("SO_RO_FIELD_FAILED_LINES=" + ",".join(sorted(set(lines), key=int)))
        print("SO_RO_FIELD_ERROR_CLASSES=" + ",".join(sorted(set(classes))))
    if args.stage in {"serviceops-ro-startup", "serviceops-ro-e2e"} and path.exists():
        # Fixed labels and public test line only; never output private logs.
        source = path.read_text(encoding="utf-8", errors="replace")
        phases = re.findall(r"^SO_RO_PHASE=(NETWORK|MONGO_SEEDED|ROAD_READY|INGRESS_LIVE|SEED_SO|SO_SEEDED|HTTP_READY|CONNECT|PROBE|PROPOSAL|SO_FIELD_ADAPTER|DENIALS|FIELD_SCHEDULE|REVOCATION|OUTAGE)$", source, re.MULTILINE)
        print("SO_RO_LAST_PHASE=" + (phases[-1] if phases else "UNKNOWN"))
        child = re.findall(r"^SO_RO_CHILD_PHASE=(APP_IMPORT|JWT_FIXTURE|UVICORN|UVICORN_RETURNED)$", source, re.MULTILINE)
        errors = re.findall(r"^SO_RO_CHILD_ERROR_CLASS=(ModuleNotFoundError|ImportError|FileNotFoundError|OSError|RuntimeError|SystemExit|ValueError|TypeError|NameError|AttributeError|AssertionError|ValidationError|KeyError|PermissionError|SyntaxError)$", source, re.MULTILINE)
        missing = re.findall(r"^SO_RO_CHILD_MISSING=(serviceops_api|serviceops_core|uvicorn|httpx|jwt|fastapi|pydantic|PIL|reportlab|qrcode|cryptography|OTHER)$", source, re.MULTILINE)
        exits = re.findall(r"^SO_RO_CHILD_EXIT=(-?[0-9]{1,3})$", source, re.MULTILINE)
        print("SO_RO_CHILD_LAST_PHASE=" + (child[-1] if child else "UNKNOWN"))
        if errors:
            print("SO_RO_CHILD_ERROR_CLASS=" + errors[-1])
        if missing:
            print("SO_RO_CHILD_MISSING=" + missing[-1])
        if exits:
            print("SO_RO_CHILD_EXIT=" + exits[-1])
        if status != "PASS":
            lines = re.findall(r"^SO_RO_PUBLIC_TEST_LINE=([1-9][0-9]{0,3})$", source, re.MULTILINE)
            classes = re.findall(r"^SO_RO_ERROR_CLASS=(AssertionError|RuntimeError|CalledProcessError|ImportError|ModuleNotFoundError|ValueError|TypeError|KeyError|AttributeError|CoreError|HTTPException|ConnectError|ReadTimeout|OperationFailure|ProvisioningError)$", source, re.MULTILINE)
            print("SO_RO_PUBLIC_TEST_LINE=" + (lines[-1] if lines else "UNKNOWN"))
            print("SO_RO_ERROR_CLASS=" + (classes[-1] if classes else "UNKNOWN"))
            modes = re.findall(r"^SO_MCP_ROUTE_MODE=(a|b):(allow|deny|quota|ro-disabled|management-disabled|management-write)$", source, re.MULTILINE)
            js_lines = re.findall(r"e2e-serviceops-customer\.mjs:([1-9][0-9]{0,3}):[0-9]+\)", source)
            print("SO_MCP_LAST_ROUTE_MODE=" + (":".join(modes[-1]) if modes else "UNKNOWN"))
            print("SO_MCP_PUBLIC_JS_LINE=" + (js_lines[-1] if js_lines else "UNKNOWN"))
        elif args.stage == "serviceops-ro-startup":
            if source.count("SO_RO_STARTUP=PASS") != 1:
                status = "FAIL"
            else:
                print("SO_RO_STARTUP=PASS")
        else:
            markers = ("SO_RO_OPERATOR_BOOTSTRAP=PASS", "SO_RO_DEPOT_ADDRESS=PASS", "SO_RO_POLAND_NATIONAL_GRAPH=PASS", "SO_RO_MANAGED_PROVISIONING=PASS", "SO_RO_MANAGED_REVOKE_ROTATE=PASS",
                       "SO_RO_REAL_COORDINATE_CHAIN=PASS", "SO_RO_TENANT_AND_EDGE_DENIALS=PASS",
                       "RO_FIELD_SERVICE_REAL_GRAPH=PASS", "SO_RO_FIELD_ADAPTER_REAL_GRAPH=PASS",
                       "SO_RO_KRAKOW_FIELD_ADAPTER=PASS", "SO_RO_REVOCATION_OUTAGE_MANUAL_CORE=PASS",
                       "SO_RO_E2E_RESULT=PASS")
            if os.environ.get("RO_POLAND_ONLY") == "1":
                markers += ("SO_RO_POLAND_ONLY_READY=PASS",)
            if os.environ.get("SO_MCP_ROUTE_E2E") == "1":
                markers += ("SO_MCP_ROUTE_POLAND_REAL_CHAIN=PASS",)
            if os.environ.get("SO_MCP_MANAGEMENT_E2E") == "1":
                markers += ("SO_MCP_MANAGEMENT_RO_POLAND=PASS", "SO_MCP_MANAGEMENT_WRITE=PASS", "SO_MCP_MODULE_MANAGEMENT=PASS")
            if any(source.count(marker) != 1 for marker in markers):
                status = "FAIL"
            else:
                for marker in markers:
                    print(marker)
    if args.stage in {"serviceops-web-install", "serviceops-web-test", "serviceops-web-build"} and status == "FAIL" and path.exists():
        # Emit only fixed error codes and file ordinals; never raw private output.
        source = path.read_text(encoding="utf-8", errors="replace")
        if args.stage == "serviceops-web-install":
            codes = re.findall(r"^npm (?:ERR!|error) code (EUSAGE|ERESOLVE|E404|ETARGET|EINTEGRITY|ENOTFOUND|ECONNRESET|ETIMEDOUT|E401|E403|EBADENGINE|EAI_AGAIN)\s*$", source, re.MULTILINE)
            print("SO_WEB_NPM_ERROR=" + (codes[-1] if codes else "UNKNOWN"))
        elif args.stage == "serviceops-web-test":
            files = sorted(p.relative_to(Path(args.cwd)).as_posix() for p in (Path(args.cwd) / "src").rglob("*")
                           if p.is_file() and re.search(r"\.(?:test|spec)\.[jt]sx?$", p.name))
            ordinals = {name: i + 1 for i, name in enumerate(files)}
            findings = set()
            report_path = Path(temp) / "so-web-vitest.json"
            if report_path.is_file():
                try:
                    report = json.loads(report_path.read_text(encoding="utf-8"))
                    for suite in report.get("testResults", []):
                        if suite.get("status") != "failed":
                            continue
                        name = Path(suite["name"]).resolve().relative_to(Path(args.cwd).resolve()).as_posix()
                        if name in ordinals:
                            findings.add(ordinals[name])
                    for key in ("numFailedTestSuites", "numFailedTests", "numTotalTests"):
                        count = report.get(key)
                        if type(count) is int and 0 <= count <= 100000:
                            print("SO_WEB_" + key.upper() + "=" + str(count))
                except (OSError, ValueError, TypeError, KeyError, AttributeError):
                    print("SO_WEB_REPORT=INVALID")
            else:
                print("SO_WEB_REPORT=MISSING")
            # Vitest pretty output may contain ANSI sequences and absolute paths.
            source = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", source)
            for match in re.finditer(r"^\s*FAIL\s+(?:[^\n]*?/)?(src/[\w./-]+\.(?:test|spec)\.[jt]sx?)", source, re.MULTILINE):
                if match[1] in ordinals:
                    findings.add(ordinals[match[1]])
            print("SO_WEB_TEST_FILE_INDEX_SIZE=" + str(len(files)))
            print("SO_WEB_FAILED_TEST_ORDINALS=" + ",".join(map(str, sorted(findings))))
        else:
            codes = sorted(set(re.findall(r"\berror (TS[0-9]{4,5}):", source)))
            print("SO_WEB_TYPESCRIPT_CODES=" + (",".join(codes) if codes else "NONE"))
    print(f"QDIP_STAGE_{args.stage.upper().replace('-', '_')}={status}")
    return 0 if status == "PASS" else 1

if __name__ == "__main__":
    raise SystemExit(main())
