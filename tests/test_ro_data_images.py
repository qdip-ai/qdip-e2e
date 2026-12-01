"""Offline checks for qualified artifact reuse, invalidation and failure boundaries."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import ro_data_images as images


class PreparedDataTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for path in images.DOCKERFILES.values():
            file = self.root / path
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text("data recipe")
        package = self.root / "src/qdip_route_optimizer"
        (package / "geocoder").mkdir(parents=True)
        for name in ("__init__.py", "geocoder/index.py", "geocoder/api.py", "geocoder/ingest.py", "geocoder/qualify.py"):
            (package / name).write_text(name)
        self.manifest = self.root / "manifest.json"
        self.digest = "sha256:" + "a" * 64
        self.revision = "2026-12-01-r1"

    def test_only_recipe_or_revision_changes_tag(self):
        before = images.data_tag(self.root, "poland", self.revision)
        (self.root / "unrelated.py").write_text("application change")
        self.assertEqual(before, images.data_tag(self.root, "poland", self.revision))
        self.assertNotEqual(before, images.data_tag(self.root, "poland", "2026-12-01-r2"))
        (self.root / images.DOCKERFILES["poland"]).write_text("new OSRM recipe")
        self.assertNotEqual(before, images.data_tag(self.root, "poland", self.revision))

    def test_geocoder_recipe_tracks_importer(self):
        before = images.data_tag(self.root, "geocoder", self.revision)
        (self.root / "src/qdip_route_optimizer/geocoder/ingest.py").write_text("new importer")
        self.assertNotEqual(before, images.data_tag(self.root, "geocoder", self.revision))

    def test_normal_ci_missing_data_fails_without_build_or_push(self):
        with patch.object(images, "registry_digest", return_value=None), \
                patch.object(images, "run_stage") as build, \
                patch.object(images.subprocess, "run") as docker:
            with self.assertRaisesRegex(images.DataError, "DATA_NOT_PREPARED"):
                images.resolve(self.root, "poland", self.revision, self.manifest)
        build.assert_not_called()
        docker.assert_not_called()
        self.assertFalse(self.manifest.exists())

    def test_normal_ci_resolves_existing_data_read_only(self):
        with patch.object(images, "registry_digest", return_value=self.digest), \
                patch.object(images, "run_stage") as build, \
                patch.object(images.subprocess, "run") as docker:
            images.resolve(self.root, "poland", self.revision, self.manifest)
        build.assert_not_called()
        docker.assert_not_called()
        self.assertEqual(images.prepared_ref(self.root, "poland", self.revision, self.manifest),
                         f"{images.REGISTRY}@{self.digest}")

    def test_existing_artifact_never_rebuilds_or_pushes(self):
        with patch.object(images, "registry_digest", return_value=self.digest), \
                patch.object(images, "run_stage") as build, \
                patch.object(images.subprocess, "run") as docker:
            images.prepare(self.root, "poland", self.revision, self.manifest)
        build.assert_not_called()
        docker.assert_not_called()
        self.assertEqual(images.prepared_ref(self.root, "poland", self.revision, self.manifest),
                         f"{images.REGISTRY}@{self.digest}")

    def test_missing_artifact_builds_data_only_once_before_publish(self):
        with patch.object(images, "registry_digest", side_effect=[None, self.digest]), \
                patch.object(images, "fetch_poland_input") as fetch, \
                patch.object(images, "run_stage") as build, \
                patch.object(images.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)) as docker:
            images.prepare(self.root, "geocoder", self.revision, self.manifest)
        build.assert_called_once()
        stage, _, args = build.call_args.args
        self.assertEqual(stage, "ro-national-geocoder")
        self.assertEqual(args[args.index("--target") + 1], "geocoder-data")
        self.assertIn("--provenance=false", args)
        self.assertIn("RO_POLAND_PREFETCHED=1", args)
        self.assertTrue(args[args.index("--build-context") + 1].startswith("osm-input="))
        fetch.assert_called_once()
        docker.assert_called_once()
        self.assertEqual(docker.call_args.args[0][:2], ["docker", "push"])

    def test_fetch_national_source_records_exact_verified_bytes(self):
        data = b"synthetic extract"
        directory = self.root / "osm"
        directory.mkdir()

        def fetch(stage, timeout, args):
            self.assertEqual(stage, "ro-geocoder-download")
            self.assertEqual(args[:3], ["env", "-u", "GHCR_TOKEN"])
            self.assertIn("qdip_route_optimizer.geocoder.download", args)
            Path(args[args.index("--output") + 1]).write_bytes(data)

        with patch.object(images, "run_stage", side_effect=fetch):
            images.fetch_poland_input(self.root, directory)
        self.assertEqual((directory / "poland.sha256").read_text(),
                         hashlib.sha256(data).hexdigest() + "  poland.osm.pbf\n")

    def test_failed_host_download_never_starts_docker_or_publishes(self):
        with patch.object(images, "registry_digest", return_value=None), \
                patch.object(images, "fetch_poland_input", side_effect=images.DataError("MISSING_NATIONAL_EXTRACT")), \
                patch.object(images, "run_stage") as build, \
                patch.object(images.subprocess, "run") as docker:
            with self.assertRaisesRegex(images.DataError, "MISSING_NATIONAL_EXTRACT"):
                images.prepare(self.root, "geocoder", self.revision, self.manifest)
        build.assert_not_called()
        docker.assert_not_called()
        self.assertFalse(self.manifest.exists())

    def test_failed_qualification_does_not_publish(self):
        with patch.object(images, "registry_digest", return_value=None), \
                patch.object(images, "fetch_poland_input"), \
                patch.object(images, "run_stage", side_effect=subprocess.CalledProcessError(1, ["build"])), \
                patch.object(images.subprocess, "run") as docker:
            with self.assertRaises(subprocess.CalledProcessError):
                images.prepare(self.root, "geocoder", self.revision, self.manifest)
        docker.assert_not_called()
        self.assertFalse(self.manifest.exists())

    def test_registry_auth_failure_is_not_cache_miss(self):
        tag = images.data_tag(self.root, "geocoder", self.revision)
        token = (200, b'{"token":"synthetic"}', "")
        with patch.dict(images.os.environ, {"GITHUB_ACTOR": "fixture", "GHCR_TOKEN": "fixture"}):
            with patch.object(images, "registry_request", return_value=(403, b"{}", "")):
                with self.assertRaisesRegex(images.DataError, "REGISTRY_TOKEN_HTTP_403"):
                    images.registry_digest(tag, missing_ok=True)
            with patch.object(images, "registry_request", side_effect=[token, (403, b"{}", "")]):
                with self.assertRaisesRegex(images.DataError, "REGISTRY_MANIFEST_HTTP_403"):
                    images.registry_digest(tag, missing_ok=True)
            missing = (404, b'{"errors":[{"code":"MANIFEST_UNKNOWN"}]}', "")
            with patch.object(images, "registry_request", side_effect=[token, missing]):
                self.assertIsNone(images.registry_digest(tag, missing_ok=True))
            with patch.object(images, "registry_request", side_effect=[token, (404, b'{"errors":[{"code":"DENIED"}]}', "")]):
                with self.assertRaisesRegex(images.DataError, "REGISTRY_MANIFEST_HTTP_404"):
                    images.registry_digest(tag, missing_ok=True)

    def test_registry_digest_verifies_actual_manifest_bytes(self):
        tag = images.data_tag(self.root, "poland", self.revision)
        body = b'{"schemaVersion":2}'
        digest = "sha256:" + hashlib.sha256(body).hexdigest()
        token = (200, b'{"token":"synthetic"}', "")
        with patch.dict(images.os.environ, {"GITHUB_ACTOR": "fixture", "GHCR_TOKEN": "fixture"}):
            with patch.object(images, "registry_request", side_effect=[token, (200, body, digest)]):
                self.assertEqual(images.registry_digest(tag), digest)
            with patch.object(images, "registry_request", side_effect=[token, (200, body, self.digest)]):
                with self.assertRaisesRegex(images.DataError, "INVALID_REGISTRY_DIGEST"):
                    images.registry_digest(tag)

    def test_runtime_requires_matching_digest_no_import_fallback(self):
        record = {"tag": images.data_tag(self.root, "poland", self.revision), "digest": self.digest}
        self.manifest.write_text(json.dumps(record))
        with patch.object(images, "run_stage") as build:
            images.build_runtime(self.root, "poland", self.revision, self.manifest)
        args = build.call_args.args[2]
        self.assertIn(f"RO_GRAPH_DATA_IMAGE={images.REGISTRY}@{self.digest}", args)
        self.assertEqual(args[args.index("--target") + 1], "runtime")
        record["digest"] = "latest"
        self.manifest.write_text(json.dumps(record))
        with patch.object(images, "run_stage") as build, self.assertRaises(images.DataError):
            images.build_runtime(self.root, "poland", self.revision, self.manifest)
        build.assert_not_called()

    def test_stale_manifest_fails_closed(self):
        self.manifest.write_text(json.dumps({"tag": images.data_tag(self.root, "poland", "old"), "digest": self.digest}))
        with self.assertRaises(images.DataError):
            images.prepared_ref(self.root, "poland", self.revision, self.manifest)


if __name__ == "__main__":
    unittest.main()
