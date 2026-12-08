"""Independent Kernel E2E: CP-SAT solver profile `pure-cover-v1` (ASS) vs `default`.

Runs against a qdip-core checkout at an immutable SHA (current directory, installed), through
the public Kernel boundary only (DecisionKernel.execute). Fixtures are generated here, not
taken from Core tests. Checks:

  1. default profile: diagnostics keys and Kernel v1 behaviour unchanged;
  2. pure-cover-v1 activation: rule applied on pure set cover only, recorded parameters;
  3. mathematical correctness: independent feasibility/objective check, brute-force optimum
     on small covers, equal optimum to default on the rest;
  4. actionability: EXACT only with OPTIMAL, no solution otherwise (incl. time limit);
  5. replay and freeze: identical manifest/replay, verify_semantic_replay positive and
     negative, frozen Kernel v1 schema structure equal to the dev 9650b2e anchor, and the
     full freeze evidence (all schema hashes, qualification spec/IR hashes, runtime source and
     acceptance-test hashes) byte-identical to a baseline `--freeze-report` produced in an
     identical environment (same Python, pydantic, pydantic_core and installed distributions).

No network, no secrets, no persistence. Prints KERNEL_ASS_PROFILE_E2E=PASS on success and
a sanitized JSON summary; exits non-zero on any failure.
"""

from __future__ import annotations

import hashlib
import importlib.metadata
import itertools
import json
import os
import pathlib
import platform
import random
import sys
from decimal import Decimal

from app.runtime.contracts import (
    CanonicalDecisionIR,
    ConstraintRelation,
    ConstraintSpec,
    DecisionSpec,
    ExecutionResult,
    LinearTerm,
    ObjectiveSense,
    ObjectiveSpec,
    SemanticReplayContract,
    SemanticStatus,
    VariableKind,
    VariableSpec,
)
from app.runtime.kernel import DecisionKernel
from app.runtime.replay import SemanticReplayMismatch, verify_semantic_replay
from app.runtime.solver import CpSatAdapter, NormalizedSolveStatus, SolverExecutionControl

PROFILE = "pure-cover-v1"
TIME_LIMIT_MS = 30_000
# Kernel v1 frozen schema *structure* at qdip-core dev 9650b2e (pre-ASS anchor): sha256 of every
# schema definition's property names and required fields. Core does not pin pydantic, so the raw
# JSON-schema sha256 varies with the pydantic version; it is printed as evidence, not gated.
FROZEN_SCHEMA_STRUCTURE_SHA256 = {
    "DecisionSpec": "65b0e9a57a44bce1f7f97112f3dcdf66ee7898baa0c3c823a64a297d7f05bc33",
    "CanonicalDecisionIR": "a4e8a5fee2207303c307175299abfcf2035e0b6195df8accca23c609bfc09f07",
    "ExecutionResult": "758d680f7e5b226706004347c2e6f6e2ef96ee66ca7e5e6211c9a1ff17f28612",
    "SemanticReplayContract": "9bf17eb00a946d9a57a404d9683bec6afe69f3f3cea67ab9425678740f2d0bf3",
}
DEFAULT_DIAGNOSTIC_KEYS = {
    "termination_reason", "runtime_ms", "time_limit_ms", "best_bound", "relative_gap",
    "message", "backend_chain", "fallback_reason", "equivalence_evidence_id",
}
RECORD_KEYS = {
    "profile", "rule_applied", "num_search_workers", "random_seed", "absolute_gap_limit",
    "linearization_level", "determinism",
}


_PROVEN_NO_SOLUTION = {NormalizedSolveStatus.INFEASIBLE, NormalizedSolveStatus.UNBOUNDED}


class E2EFailure(AssertionError):
    pass


def check(condition: bool, message: str) -> None:
    if not condition:
        raise E2EFailure(message)


# --- independent fixtures --------------------------------------------------------------------


def cover(seed: int, rows: int, cols: int, *, density: float = 0.0) -> DecisionSpec:
    rng = random.Random(seed)
    ids = [f"s{j:04d}" for j in range(cols)]
    constraints = []
    for i in range(rows):
        k = max(2, int(cols * density)) if density else rng.randint(2, min(6, cols))
        members = sorted(rng.sample(ids, min(k, cols)))
        constraints.append(ConstraintSpec(
            id=f"e{i:04d}", relation=ConstraintRelation.GE, rhs=Decimal(1),
            terms=tuple(LinearTerm(variable_id=v, coefficient=Decimal(1)) for v in members),
        ))
    return DecisionSpec(
        decision_id=f"e2e-ass-cover-{seed}-{rows}x{cols}",
        variables=tuple(VariableSpec(id=v, kind=VariableKind.BOOLEAN) for v in ids),
        objective=ObjectiveSpec(
            sense=ObjectiveSense.MINIMIZE,
            terms=tuple(LinearTerm(variable_id=v, coefficient=Decimal(rng.randint(1, 100)))
                        for v in ids),
        ),
        constraints=tuple(constraints),
    )


def mutate(spec: DecisionSpec, **changes) -> DecisionSpec:
    return spec.model_copy(update=changes)


def negatives(base: DecisionSpec) -> dict[str, DecisionSpec]:
    first = base.constraints[0]
    ids = [v.id for v in base.variables]
    swap = lambda c: (c, *base.constraints[1:])  # noqa: E731
    integer = (VariableSpec(id=ids[0], kind=VariableKind.INTEGER, lower_bound=Decimal(0),
                            upper_bound=Decimal(2)), *base.variables[1:])
    budget = ConstraintSpec(
        id="budget", relation=ConstraintRelation.LE, rhs=Decimal(len(ids) // 2),
        terms=tuple(LinearTerm(variable_id=v, coefficient=Decimal(1)) for v in ids),
    )
    return {
        "mixed_budget_row": mutate(base, constraints=(*base.constraints, budget)),
        "maximize": mutate(base, objective=base.objective.model_copy(
            update={"sense": ObjectiveSense.MAXIMIZE})),
        "integer_variable": mutate(base, variables=integer),
        "eq_row": mutate(base, constraints=swap(first.model_copy(
            update={"relation": ConstraintRelation.EQ}))),
        "non_unit_coefficient": mutate(base, constraints=swap(first.model_copy(update={
            "terms": (first.terms[0].model_copy(update={"coefficient": Decimal(2)}),
                      *first.terms[1:])}))),
        "too_few_rows": mutate(base, constraints=base.constraints[:9]),
    }


# --- independent mathematics -----------------------------------------------------------------


def objective_of(spec: DecisionSpec, x: dict[str, Decimal]) -> Decimal:
    return sum((t.coefficient * x[t.variable_id] for t in spec.objective.terms), Decimal(0)) \
        + spec.objective.constant


def feasible(spec: DecisionSpec, x: dict[str, Decimal]) -> bool:
    bounds = {v.id: (v.kind, v.lower_bound, v.upper_bound) for v in spec.variables}
    for vid, value in x.items():
        kind, lo, hi = bounds[vid]
        if value != value.to_integral_value():
            return False
        if kind == VariableKind.BOOLEAN and value not in (0, 1):
            return False
        if kind != VariableKind.BOOLEAN and ((lo is not None and value < lo)
                                             or (hi is not None and value > hi)):
            return False
    for c in spec.constraints:
        lhs = sum((t.coefficient * x[t.variable_id] for t in c.terms), Decimal(0))
        ok = {ConstraintRelation.GE: lhs >= c.rhs, ConstraintRelation.LE: lhs <= c.rhs,
              ConstraintRelation.EQ: lhs == c.rhs}[c.relation]
        if not ok:
            return False
    return True


def brute_force_min(spec: DecisionSpec) -> Decimal:
    ids = [v.id for v in spec.variables]
    best: Decimal | None = None
    for bits in itertools.product((0, 1), repeat=len(ids)):
        x = {v: Decimal(b) for v, b in zip(ids, bits, strict=True)}
        if feasible(spec, x):
            value = objective_of(spec, x)
            best = value if best is None or value < best else best
    check(best is not None, f"{spec.decision_id}: brute force found no cover")
    return best  # type: ignore[return-value]


# --- scenario --------------------------------------------------------------------------------


def run(spec, adapter, execution_id, time_limit_ms=TIME_LIMIT_MS):
    kernel = DecisionKernel(adapter)
    return kernel.execute(spec, execution_id=execution_id,
                          control=SolverExecutionControl(time_limit_ms=time_limit_ms))


def assert_actionability(name: str, spec: DecisionSpec, execution) -> None:
    result = execution.execution_result
    if execution.solver_result.status == NormalizedSolveStatus.OPTIMAL:
        check(result.semantic_status == SemanticStatus.EXACT, f"{name}: OPTIMAL not EXACT")
        check(result.solution is not None, f"{name}: EXACT without solution")
        check(feasible(spec, result.solution), f"{name}: returned solution infeasible")
        check(objective_of(spec, result.solution) == result.objective_value,
              f"{name}: objective does not match solution")
    else:
        # Proven INFEASIBLE/UNBOUNDED stay EXACT (no solution); anything else is unsupported.
        proven = execution.solver_result.status in _PROVEN_NO_SOLUTION
        check(result.semantic_status
              == (SemanticStatus.EXACT if proven else SemanticStatus.UNSUPPORTED),
              f"{name}: wrong semantic status for {execution.solver_result.status.value}")
        check(result.solution is None and result.objective_value is None,
              f"{name}: non-optimal result exposes a solution")


def compare(name: str, spec: DecisionSpec, base, opt, *, rule_applied: bool) -> None:
    b, o = base.execution_result, opt.execution_result
    # Default profile: Kernel v1 diagnostics unchanged.
    check(set(b.diagnostics) == DEFAULT_DIAGNOSTIC_KEYS, f"{name}: default diagnostics changed")
    check(base.solver_result.diagnostics.solver_profile is None, f"{name}: default has record")
    # Profile record.
    check(set(o.diagnostics) == DEFAULT_DIAGNOSTIC_KEYS | {"solver_profile"},
          f"{name}: profile diagnostics keys")
    record = o.diagnostics["solver_profile"]
    check(set(record) == RECORD_KEYS, f"{name}: record keys {sorted(record)}")
    check(record["profile"] == PROFILE, f"{name}: profile id")
    check(record["rule_applied"] is rule_applied, f"{name}: rule_applied={record['rule_applied']}")
    check(record["linearization_level"] == (2 if rule_applied else 1), f"{name}: level")
    check((record["num_search_workers"], record["random_seed"]) == (1, 0), f"{name}: params")
    check(Decimal(record["absolute_gap_limit"]) == 0, f"{name}: gap limit")
    check("time limit" in record["determinism"], f"{name}: determinism note")
    # Replay / manifest identity.
    check(o.manifest == b.manifest, f"{name}: manifest differs")
    check(opt.replay_contract == base.replay_contract, f"{name}: replay contract differs")
    check(o.ir_hash == b.ir_hash, f"{name}: ir_hash differs")
    verify_semantic_replay(spec, opt.replay_contract)
    # Mathematics and actionability.
    assert_actionability(f"{name}/default", spec, base)
    assert_actionability(f"{name}/profile", spec, opt)
    if base.solver_result.status == opt.solver_result.status == NormalizedSolveStatus.OPTIMAL:
        check(o.objective_value == b.objective_value, f"{name}: optimum differs")
    elif (opt.solver_result.status == NormalizedSolveStatus.OPTIMAL
          and spec.objective.sense == ObjectiveSense.MINIMIZE
          and base.solver_result.objective_value is not None):
        # A proven optimum can never be worse than any feasible incumbent (minimisation).
        check(o.objective_value <= base.solver_result.objective_value,
              f"{name}: proven optimum worse than default incumbent")


def _sha256_json(value) -> str:
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def schema_structure_sha256(model) -> str:
    schema = model.model_json_schema()
    definitions = {"#": schema, **schema.get("$defs", {})}
    return _sha256_json({
        name: [sorted(d.get("properties", {})), sorted(d.get("required", []))]
        for name, d in sorted(definitions.items())
    })


# Full Kernel v1 freeze evidence, minus run identity. Must be byte-identical between the
# baseline and the candidate when both are computed in an identical environment.
FREEZE_IDENTITY_FIELDS = {"commit_sha", "ci_run_id", "manifest_sha256"}


def environment_fingerprint() -> dict[str, str]:
    import app

    # Installed third-party distributions only: metadata found inside the source tree under
    # test (e.g. a checkout's own *.egg-info) is the code being compared, not the environment.
    source_root = pathlib.Path(app.__file__).resolve().parents[1]
    distributions = sorted(
        f"{d.metadata['Name'].lower()}=={d.version}"
        for d in importlib.metadata.distributions()
        if not pathlib.Path(str(d.locate_file(""))).resolve().is_relative_to(source_root)
    )
    return {
        "python": platform.python_version(),
        "implementation": platform.python_implementation(),
        "machine": platform.machine(),
        "pydantic": importlib.metadata.version("pydantic"),
        "pydantic_core": importlib.metadata.version("pydantic_core"),
        "distributions_sha256": _sha256_json(distributions),
    }


def freeze_report() -> dict[str, object]:
    from app.runtime.freeze_evidence import build_freeze_evidence

    evidence = build_freeze_evidence(commit_sha="0" * 40, ci_run_id="")
    return {
        "environment": environment_fingerprint(),
        "freeze": {k: v for k, v in sorted(evidence.items()) if k not in FREEZE_IDENTITY_FIELDS},
    }


def check_full_freeze(baseline_json: str | None, summary: dict[str, object]) -> None:
    check(bool(baseline_json), "KERNEL_ASS_BASELINE_FREEZE (baseline --freeze-report) required")
    baseline = json.loads(baseline_json)  # type: ignore[arg-type]
    candidate = freeze_report()
    summary["freeze_environment"] = candidate["environment"]
    summary["freeze_candidate"] = candidate["freeze"]
    check(baseline["environment"] == candidate["environment"],
          "baseline and candidate environments differ: "
          f"{baseline['environment']} != {candidate['environment']}")
    differing = sorted(
        k for k in set(baseline["freeze"]) | set(candidate["freeze"])  # type: ignore[arg-type]
        if baseline["freeze"].get(k) != candidate["freeze"].get(k)  # type: ignore[union-attr]
    )
    check(not differing, f"full freeze evidence differs from baseline: {differing}")


def main() -> int:
    from app.runtime.solver.cp_sat_profiles import CpSatProfile

    summary: dict[str, object] = {"version": "qdip.e2e.kernel-ass-profile.v1", "cases": []}
    default, profile = CpSatAdapter(), CpSatAdapter(profile=CpSatProfile(PROFILE))
    check(default.profile == CpSatProfile.DEFAULT, "adapter default profile")
    cases: list = summary["cases"]  # type: ignore[assignment]

    # 5. freeze
    models = {"DecisionSpec": DecisionSpec, "CanonicalDecisionIR": CanonicalDecisionIR,
              "ExecutionResult": ExecutionResult,
              "SemanticReplayContract": SemanticReplayContract}
    summary["schema_json_sha256_this_runtime"] = {
        name: _sha256_json(model.model_json_schema()) for name, model in models.items()
    }
    for name, model in models.items():
        check(schema_structure_sha256(model) == FROZEN_SCHEMA_STRUCTURE_SHA256[name],
              f"frozen schema structure {name}")
    print("KERNEL_ASS_FREEZE_SCHEMAS=PASS", flush=True)
    check_full_freeze(os.environ.get("KERNEL_ASS_BASELINE_FREEZE"), summary)
    print("KERNEL_ASS_FREEZE_FULL_HASHES=PASS", flush=True)

    # 1-4 positives: small (brute force) and larger pure covers.
    positives = [cover(s, 14, 12) for s in (5101, 5102, 5103, 5104)]
    positives += [cover(5201, 100, 400), cover(5202, 200, 800, density=0.02)]
    for spec in positives:
        name = spec.decision_id
        base = run(spec, default, name)
        opt = run(spec, profile, name)
        compare(name, spec, base, opt, rule_applied=True)
        exact = None
        if len(spec.variables) <= 16:
            exact = brute_force_min(spec)
            check(opt.execution_result.objective_value == exact, f"{name}: not brute-force optimum")
        again = run(spec, profile, name)
        if opt.solver_result.status == NormalizedSolveStatus.OPTIMAL:
            check(again.execution_result.objective_value == opt.execution_result.objective_value,
                  f"{name}: repeated OPTIMAL objective differs")
        cases.append({"case": name, "rule_applied": True,
                      "default_status": base.solver_result.status.value,
                      "profile_status": opt.solver_result.status.value,
                      "objective_equal": opt.execution_result.objective_value
                      == base.execution_result.objective_value,
                      "brute_force_checked": exact is not None})
    print("KERNEL_ASS_PURE_COVER_ACTIVATION=PASS", flush=True)

    # Negatives: profile must not apply; behaviour equals default.
    for label, spec in negatives(cover(5301, 30, 40)).items():
        name = f"negative/{label}"
        base = run(spec, default, label)
        opt = run(spec, profile, label)
        compare(name, spec, base, opt, rule_applied=False)
        cases.append({"case": name, "rule_applied": False,
                      "default_status": base.solver_result.status.value,
                      "profile_status": opt.solver_result.status.value})
    print("KERNEL_ASS_NEGATIVE_CONTROLS=PASS", flush=True)

    # Replay negative: a changed DecisionSpec must not replay against the contract.
    spec = positives[0]
    opt = run(spec, profile, "replay-p")
    changed = mutate(spec, objective=spec.objective.model_copy(update={
        "constant": spec.objective.constant + 1}))
    try:
        verify_semantic_replay(changed, opt.replay_contract)
    except SemanticReplayMismatch:
        pass
    else:
        raise E2EFailure("replay accepted a changed DecisionSpec")
    print("KERNEL_ASS_REPLAY=PASS", flush=True)

    # Time-limit actionability (status may vary by run; invariants may not).
    big = cover(5401, 400, 2000, density=0.02)
    for adapter, tag in ((default, "d"), (profile, "p")):
        execution = run(big, adapter, f"tl-{tag}", time_limit_ms=200)
        assert_actionability(f"time_limit/{tag}", big, execution)
        cases.append({"case": f"time_limit/{tag}",
                      "status": execution.solver_result.status.value,
                      "semantic_status": execution.execution_result.semantic_status.value})
    print("KERNEL_ASS_TIME_LIMIT_ACTIONABILITY=PASS", flush=True)

    print(json.dumps(summary, indent=2, sort_keys=True), flush=True)
    print("KERNEL_ASS_PROFILE_E2E=PASS", flush=True)
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--freeze-report"]:
        print("KERNEL_FREEZE_REPORT " + json.dumps(freeze_report(), sort_keys=True,
                                                  separators=(",", ":")), flush=True)
        sys.exit(0)
    try:
        sys.exit(main())
    except (E2EFailure, SemanticReplayMismatch) as error:
        print(f"KERNEL_ASS_PROFILE_E2E=FAIL {error}", flush=True)
        sys.exit(1)
