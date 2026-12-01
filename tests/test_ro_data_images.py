"""Offline checks for qualified artifact reuse, invalidation and failure boundaries."""
from __future__ import annotations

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
                patch.object(images, "run_stage") as build, \
                patch.object(images.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)) as docker:
            images.prepare(self.root, "geocoder", self.revision, self.manifest)
        build.assert_called_once()
        stage, _, args = build.call_args.args
        self.assertEqual(stage, "ro-national-geocoder")
        self.assertEqual(args[args.index("--target") + 1], "geocoder-data")
        self.assertIn("--provenance=false", args)
        docker.assert_called_once()
        self.assertEqual(docker.call_args.args[0][:2], ["docker", "push"])

    def test_failed_qualification_does_not_publish(self):
        with patch.object(images, "registry_digest", return_value=None), \
                patch.object(images, "run_stage", side_effect=subprocess.CalledProcessError(1, ["build"])), \
                patch.object(images.subprocess, "run") as docker:
            with self.assertRaises(subprocess.CalledProcessError):
                images.prepare(self.root, "geocoder", self.revision, self.manifest)
        docker.assert_not_called()
        self.assertFalse(self.manifest.exists())

    def test_registry_auth_failure_is_not_cache_miss(self):
        with patch.object(images.subprocess, "run", return_value=subprocess.CompletedProcess([], 1, "", "403 denied: not found")):
            with self.assertRaises(images.DataError):
                images.registry_digest("tag", missing_ok=True)
        with patch.object(images.subprocess, "run", return_value=subprocess.CompletedProcess([], 1, "", "manifest unknown")):
            self.assertIsNone(images.registry_digest("tag", missing_ok=True))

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
