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
   - **full freeze evidence** (`app.runtime.freeze_evidence.build_freeze_evidence`) is
     byte-identical to the baseline. That evidence covers all four schema sha256s, the
     qualification spec/IR hashes, the runtime source and acceptance-test hashes, and the
     version/domain fields (run identity excluded).
   - The baseline is a `--freeze-report` from the base SHA. The gate first requires an
     identical environment: same Python, implementation, machine, pydantic, pydantic_core,
     and sha256 of the installed third-party distributions.
   - A structural check (property names and required per definition, dev `9650b2e`
     anchor) is kept as a pydantic-independent second line. It does **not** see
     types or constraints; the full hashes do.

Markers:
- `KERNEL_ASS_FREEZE_SCHEMAS`
- `KERNEL_ASS_FREEZE_FULL_HASHES`
- `KERNEL_ASS_PURE_COVER_ACTIVATION`
- `KERNEL_ASS_NEGATIVE_CONTROLS`
- `KERNEL_ASS_REPLAY`
- `KERNEL_ASS_TIME_LIMIT_ACTIONABILITY`
- final `KERNEL_ASS_PROFILE_E2E=PASS`

A missing marker or `FAIL` fails the gate.

Nondeterminism: time-limited incumbents may differ between runs. The script asserts only
invariants for them and never compares their objective values.

## Run (existing Railway CI sandbox, exact SHAs)

Use the same Dockerfile (`deploy/qa/kernel-perf-01.Dockerfile` from qdip-core) for both
runners. Pin both to an exact commit. Fetch the script from qdip-e2e at a pinned commit and
verify its sha256 before running it. `PYTHONPATH=/workspace` makes the freeze evidence read
the checked-out source tree.

1. **Baseline** (base SHA, e.g. dev): run with `--freeze-report`. Copy the single
   `KERNEL_FREEZE_REPORT {...}` JSON line. It holds no secrets, only hashes and versions.
2. **Candidate** (PR SHA): set the variable `KERNEL_ASS_BASELINE_FREEZE=<that JSON>` and run
   with no arguments.

```sh
python -c "import hashlib,urllib.request as u;b=u.urlopen('https://raw.githubusercontent.com/qdip-ai/qdip-e2e/<E2E_SHA>/scripts/kernel_ass_profile_e2e.py').read();assert hashlib.sha256(b).hexdigest()=='<SHA256>';open('/tmp/e2e.py','wb').write(b)" && PYTHONPATH=/workspace python /tmp/e2e.py [--freeze-report]
```

If the environments differ, the run fails. Rebuild, do not relabel. Record both SHAs, the
script sha256, both reports and the markers, then delete the services.

Locally, from one interpreter:
- check out the base SHA into a worktree;
- run `PYTHONPATH=<worktree> python kernel_ass_profile_e2e.py --freeze-report`;
- run the candidate with `PYTHONPATH=<qdip-core>` and `KERNEL_ASS_BASELINE_FREEZE` set.
