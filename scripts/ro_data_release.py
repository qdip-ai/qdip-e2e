"""Publish only qualified public OSM data from an exact, data-only OCI digest."""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import subprocess
import tempfile
from pathlib import Path

REGISTRY = "ghcr.io/qdip-ai/qdip-e2e-ro-data"
REPO = "qdip-ai/qdip-e2e"
DIGESTS = {
    "poland": "sha256:2c8de8de02dc32f9766cf12c354291ac9520ec977e34a65372d7259aac0f5f3d",
    "geocoder": "sha256:0a74acd66dd8692fe9e14591f72ef44e07b37e0a7ccf7caa20f1ed89e2d62029",
}
GRAPH_METADATA = {"source.sha256", "graph-files.sha256", "graph-revision.sha256"}


def sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def validate_payload(kind: str, root: Path) -> list[Path]:
    files = sorted(root.iterdir())
    if not files or any(p.is_symlink() or not p.is_file() for p in files):
        raise ValueError("Unexpected data payload type")
    names = {p.name for p in files}
    if kind == "geocoder":
        if names != {"addresses.sqlite", "sources.sha256"}:
            raise ValueError("Unexpected geocoder file")
        with (root / "addresses.sqlite").open("rb") as stream:
            if stream.read(16) != b"SQLite format 3\x00":
                raise ValueError("Invalid SQLite file")
        hashes = (root / "sources.sha256").read_text().splitlines()
        expected = {"poland", "warsaw", "berlin", "kyiv", "krakow"}
        actual = set()
        for row in hashes:
            match = re.fullmatch(r"[a-f0-9]{64}  ([a-z]+)\.osm\.pbf", row)
            if not match:
                raise ValueError("Invalid source manifest")
            actual.add(match.group(1))
        if actual != expected or len(hashes) != len(expected):
            raise ValueError("Incomplete source manifest")
        return files
    if kind != "poland":
        raise ValueError("Unknown provider")
    graph = names - GRAPH_METADATA
    if not GRAPH_METADATA <= names or not {
        "city.osrm.properties", "city.osrm.mldgr", "city.osrm.partition"
    } <= graph:
        raise ValueError("Incomplete national graph")
    if any(not re.fullmatch(r"city\.osrm(?:\.[A-Za-z0-9_-]+)*", n) for n in graph):
        raise ValueError("Unexpected graph file")
    manifest = root / "graph-files.sha256"
    seen = set()
    for row in manifest.read_text().splitlines():
        match = re.fullmatch(r"([a-f0-9]{64})  /data/(city\.osrm\.[A-Za-z0-9_.-]+)", row)
        if not match:
            raise ValueError("Invalid graph manifest")
        digest, name = match.groups()
        if name in seen or name not in graph or sha256(root / name) != digest:
            raise ValueError("Graph file digest mismatch")
        seen.add(name)
    if seen != graph - {"city.osrm"}:
        raise ValueError("Incomplete graph manifest")
    if (root / "graph-revision.sha256").read_text().strip() != sha256(manifest):
        raise ValueError("Graph revision mismatch")
    if not re.fullmatch(r"[a-f0-9]{64}  /data/city\.osm\.pbf\n?", (root / "source.sha256").read_text()):
        raise ValueError("Invalid graph source digest")
    return files


def copy_payload(kind: str, root: Path) -> None:
    ref = f"{REGISTRY}@{DIGESTS[kind]}"
    subprocess.run(["docker", "pull", "--platform=linux/amd64", ref], check=True)
    cid = subprocess.check_output(
        ["docker", "create", "--entrypoint", "/not-executed", ref],
        text=True,
    ).strip()
    if not re.fullmatch(r"[a-f0-9]{64}", cid):
        raise ValueError("Unexpected container ID")
    try:
        path = "/data" if kind == "poland" else "/index"
        subprocess.run(["docker", "cp", f"{cid}:{path}/.", str(root)], check=True)
    finally:
        subprocess.run(["docker", "rm", cid], check=True, stdout=subprocess.DEVNULL)


def archive(root: Path, files: list[Path], output: Path) -> str:
    # Each asset is <= 1 GiB, below the GitHub Releases per-file limit.
    subprocess.run(
        ["bash", "-o", "pipefail", "-c",
         'tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner '
         '-C "$1" -cf - -- "${@:3}" | gzip -1 -n | '
         'split -b 1G -d -a 3 - "$2/data.tar.gz.part-"',
         "archive", str(root), str(output), *(p.name for p in files)],
        check=True,
    )
    parts = sorted(output.glob("data.tar.gz.part-*"))
    if not parts or any(not re.fullmatch(r"data\.tar\.gz\.part-[0-9]{3}", p.name) for p in parts):
        raise ValueError("Invalid release assets")
    manifest = output / "SHA256SUMS"
    manifest.write_text("".join(f"{sha256(p)}  {p.name}\n" for p in parts))
    return sha256(manifest)


def publish(kind: str) -> None:
    digest = DIGESTS[kind]
    tag = f"ro-osm-{kind}-{digest[7:23]}"
    with tempfile.TemporaryDirectory(prefix="ro-public-data-") as directory:
        root = Path(directory) / "data"
        output = Path(directory) / "release"
        root.mkdir()
        output.mkdir()
        copy_payload(kind, root)
        files = validate_payload(kind, root)
        checksum = archive(root, files, output)
        notes = (
            "Data-only, no application code or customer data. "
            f"Qualified source OCI digest: {digest}. "
            "Data © OpenStreetMap contributors; ODbL 1.0 "
            "(https://www.openstreetmap.org/copyright). "
            "Extracts: https://download.geofabrik.de/ and "
            "https://download.bbbike.org/. "
            f"SHA256SUMS digest: {checksum}."
        )
        # Never overwrite an existing published artifact or publish a partial
        # upload. Draft creation fails if the deterministic tag already exists.
        subprocess.run(
            ["gh", "release", "create", tag, "--repo", REPO, "--draft",
             "--target", os.environ["GITHUB_SHA"], "--title",
             f"Qualified public OSM data: {kind}", "--notes", notes],
            check=True,
        )
        subprocess.run(
            ["gh", "release", "upload", tag, "--repo", REPO,
             *(str(p) for p in sorted(output.iterdir()))],
            check=True,
        )
        subprocess.run(
            ["gh", "release", "edit", tag, "--repo", REPO, "--draft=false"],
            check=True,
        )
        # Anonymous access must work. No GitHub token is passed to curl.
        manifest = subprocess.check_output(
            ["curl", "-fsSL", "--retry", "3", "--connect-timeout", "15",
             "--max-time", "90",
             f"https://github.com/{REPO}/releases/download/{tag}/SHA256SUMS"],
            env={k: v for k, v in os.environ.items() if k not in {"GH_TOKEN", "GITHUB_TOKEN"}},
        )
        if hashlib.sha256(manifest).hexdigest() != checksum:
            raise ValueError("Public release manifest mismatch")
        print(f"RO_PUBLIC_DATA_RELEASE={kind} tag={tag} manifest_sha256={checksum}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--kind", required=True, choices=sorted(DIGESTS))
    publish(parser.parse_args().kind)
