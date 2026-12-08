# Kernel ASS solver profile E2E (`pure-cover-v1`)

Permanent regression gate for the opt-in CP-SAT profile in qdip-core
(`CpSatAdapter(profile=CpSatProfile.PURE_COVER_V1)`, qdip-core PR #852).
Script: `scripts/kernel_ass_profile_e2e.py`. It uses the public Kernel boundary only
(`DecisionKernel.execute`) and generates its own fixtures. It needs no network, secrets
or persistence.

## What it proves

1. **default profile:** the diagnostics key set equals Kernel v1 (no `solver_profile`).
2. **activation:** `rule_applied=true`, `linearization_level=2` on pure set covers. Six
   negative controls keep `rule_applied=false` and level 1: mixed budget row, maximize,
   integer variable, EQ row, non-unit coefficient, fewer than 10 rows.
3. **mathematics:**
   - the solution is checked independently for feasibility and objective;
   - small covers are compared with a brute-force optimum;
   - when both profiles are OPTIMAL, the optimum must be equal;
   - a proven optimum is never worse than the default incumbent;
   - a repeated OPTIMAL solve gives the same objective.
4. **actionability:**
   - only OPTIMAL is EXACT with a solution;
   - INFEASIBLE/UNBOUNDED are EXACT with no solution;
   - anything else, including time-limit FEASIBLE, is UNSUPPORTED with no solution.
5. **replay/freeze:**
   - identical manifest, `ir_hash` and replay contract;
   - `verify_semantic_replay` passes, and rejects a changed spec;
   - Kernel v1 schema structure (property names + required per definition) equals the dev
   `9650b2e` anchor. The raw JSON-schema sha256 depends on the installed pydantic
   (unpinned in Core), so it is recorded as evidence only.

Markers:
- `KERNEL_ASS_FREEZE_SCHEMAS`
- `KERNEL_ASS_PURE_COVER_ACTIVATION`
- `KERNEL_ASS_NEGATIVE_CONTROLS`
- `KERNEL_ASS_REPLAY`
- `KERNEL_ASS_TIME_LIMIT_ACTIONABILITY`
- final `KERNEL_ASS_PROFILE_E2E=PASS`

A missing marker or `FAIL` fails the gate.

Nondeterminism: time-limited incumbents may differ between runs. The script asserts only
invariants for them and never compares their objective values.

## Run (existing Railway CI sandbox, exact SHAs)

1. Create a disposable Railway service from `qdip-ai/qdip-core` at the PR SHA, using
   `deploy/qa/kernel-perf-01.Dockerfile`.
2. Use the start command below. It fetches this script from `qdip-ai/qdip-e2e` at a pinned
   commit and verifies its sha256 before running:

```sh
python -c "import hashlib,sys,urllib.request as u;b=u.urlopen('https://raw.githubusercontent.com/qdip-ai/qdip-e2e/<E2E_SHA>/scripts/kernel_ass_profile_e2e.py').read();assert hashlib.sha256(b).hexdigest()=='<SHA256>';open('/tmp/e2e.py','wb').write(b)" && python -I /tmp/e2e.py
```

Record both SHAs, the script sha256 and the markers. Then delete the service.

Locally: `cd qdip-core && python -I ../qdip-e2e/scripts/kernel_ass_profile_e2e.py`.
