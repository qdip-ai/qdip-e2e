"""Versioned OSM data artifacts, never private application images."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

REGISTRY = "ghcr.io/qdip-ai/qdip-e2e-ro-data"
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
REVISION = re.compile(r"[a-z0-9][a-z0-9.-]{0,30}")
DOCKERFILES = {
    city: f"services/route_optimizer_osrm/Dockerfile.{city}"
    for city in ("warsaw", "krakow", "poland")
}
DOCKERFILES["geocoder"] = "examples/route-optimizer/private-geocoder/Dockerfile"
RUNTIME_IMAGES = {
    "warsaw": "qdip-ro-osrm-e2e",
    "krakow": "qdip-ro-osrm-krakow-e2e",
    "poland": "qdip-ro-osrm-poland-e2e",
    "geocoder": "qdip-ro-geocoder-qualified",
}
SAFE_STAGE = Path(__file__).with_name("safe_stage.py")


class DataError(RuntimeError):
    pass


def data_tag(root: Path, kind: str, revision: str) -> str:
    if kind not in DOCKERFILES or not REVISION.fullmatch(revision):
        raise DataError("INVALID_RECIPE")
    paths = [root / DOCKERFILES[kind]]
    if kind == "geocoder":
        package = root / "src/qdip_route_optimizer"
        paths.extend(sorted((package / "geocoder").rglob("*.py")))
        paths.append(package / "__init__.py")
        if len(paths) < 5:
            raise DataError("INCOMPLETE_GEOCODER_RECIPE")
    digest = hashlib.sha256()
    digest.update(f"ro-data-v1/linux-amd64\0{kind}\0{revision}\0".encode())
    for path in sorted(paths):
        if not path.is_file() or path.is_symlink():
            raise DataError("MISSING_RECIPE_FILE")
        digest.update(path.relative_to(root).as_posix().encode() + b"\0")
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    return f"{REGISTRY}:{kind}-{revision}-{digest.hexdigest()}"


def registry_digest(tag: str, *, missing_ok: bool = False) -> str | None:
    result = subprocess.run(
        ["docker", "buildx", "imagetools", "inspect", tag],
        capture_output=True, text=True, timeout=90, check=False,
    )
    if result.returncode:
        # Only an absent version may trigger import; auth/network errors fail closed.
        message = result.stderr.lower()
        denied = re.search(r"denied|unauthori[sz]ed|forbidden|403|401|timeout", message)
        missing = re.search(r"manifest unknown|name unknown|not found", message)
        if missing_ok and missing and not denied:
            return None
        raise DataError("REGISTRY_LOOKUP_FAILED")
    values = re.findall(r"^Digest:\s+(sha256:[0-9a-f]{64})\s*$", result.stdout, re.M)
    if len(values) != 1:
        raise DataError("INVALID_REGISTRY_DIGEST")
    return values[0]


def run_stage(stage: str, timeout: int, argv: list[str]) -> None:
    subprocess.run([sys.executable, str(SAFE_STAGE), "--timeout", str(timeout),
                    stage, "--", *argv], check=True)


def prepare(root: Path, kind: str, revision: str, manifest: Path) -> None:
    tag = data_tag(root, kind, revision)
    digest = registry_digest(tag, missing_ok=True)
    if digest is not None:
        print(f"RO_DATA_REUSE={kind}", flush=True)
    else:
        print(f"RO_DATA_PREPARE={kind}", flush=True)
        stage = {"geocoder": "ro-national-geocoder",
                 "poland": "ro-national-graph"}.get(kind, "ro-road-graph")
        target = "geocoder-data" if kind == "geocoder" else "graph-data"
        budget = 5400 if kind in {"poland", "geocoder"} else 900
        run_stage(stage, budget, [
            "docker", "build", "--progress=plain", "--platform=linux/amd64",
            "--target", target, "--provenance=false", "--sbom=false",
            "--label", "org.opencontainers.image.source=https://github.com/qdip-ai/qdip-e2e",
            "-f", str(root / DOCKERFILES[kind]), "-t", tag, str(root),
        ])
        # Publish only the successful scratch target, never private build stages.
        result = subprocess.run(["docker", "push", tag], capture_output=True,
                                text=True, timeout=1800, check=False)
        if result.returncode:
            raise DataError("REGISTRY_PUSH_FAILED")
        digest = registry_digest(tag)
        print(f"RO_DATA_PUBLISHED={kind}", flush=True)
    if digest is None or not DIGEST.fullmatch(digest):
        raise DataError("MISSING_DATA_DIGEST")
    manifest.parent.mkdir(parents=True, exist_ok=True)
    manifest.write_text(json.dumps({"tag": tag, "digest": digest}, sort_keys=True) + "\n")
    print(f"RO_DATA_DIGEST_{kind.upper()}={digest}", flush=True)


def resolve(root: Path, kind: str, revision: str, manifest: Path) -> None:
    """Normal CI is read-only. Missing data must never trigger a cold build."""
    tag = data_tag(root, kind, revision)
    digest = registry_digest(tag, missing_ok=True)
    if digest is None:
        raise DataError("DATA_NOT_PREPARED")
    manifest.parent.mkdir(parents=True, exist_ok=True)
    manifest.write_text(json.dumps({"tag": tag, "digest": digest}, sort_keys=True) + "\n")
    print(f"RO_DATA_REUSE={kind}", flush=True)
    print(f"RO_DATA_DIGEST_{kind.upper()}={digest}", flush=True)


def prepared_ref(root: Path, kind: str, revision: str, manifest: Path) -> str:
    record = json.loads(manifest.read_text())
    if not isinstance(record, dict) or set(record) != {"tag", "digest"}:
        raise DataError("INVALID_DATA_MANIFEST")
    if record["tag"] != data_tag(root, kind, revision):
        raise DataError("STALE_DATA_RECIPE")
    digest = record["digest"]
    if not isinstance(digest, str) or not DIGEST.fullmatch(digest):
        raise DataError("INVALID_DATA_DIGEST")
    return f"{REGISTRY}@{digest}"


def build_runtime(root: Path, kind: str, revision: str, manifest: Path) -> None:
    ref = prepared_ref(root, kind, revision, manifest)
    arg = "RO_GEOCODER_DATA_IMAGE" if kind == "geocoder" else "RO_GRAPH_DATA_IMAGE"
    # No slow import fallback in the test lane.
    run_stage("ro-prepared-runtime", 1200, [
        "docker", "build", "--progress=plain", "--platform=linux/amd64",
        "--target", "runtime", "--build-arg", f"{arg}={ref}",
        "-f", str(root / DOCKERFILES[kind]), "-t", RUNTIME_IMAGES[kind], str(root),
    ])
    print(f"RO_DATA_RUNTIME_READY={kind}", flush=True)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("prepare", "resolve", "build-runtime"))
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--kind", required=True, choices=DOCKERFILES)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--manifest", required=True, type=Path)
    args = parser.parse_args()
    try:
        operation = {"prepare": prepare, "resolve": resolve, "build-runtime": build_runtime}[args.action]
        operation(args.root.resolve(), args.kind, args.revision, args.manifest)
    except DataError as exc:
        print(f"RO_DATA_ERROR={exc}", flush=True)
        return 1
    except (OSError, ValueError, subprocess.SubprocessError):
        print("RO_DATA_ERROR=EXECUTION_FAILED", flush=True)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
