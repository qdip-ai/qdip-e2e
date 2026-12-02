from __future__ import annotations

import hashlib
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import ro_data_release as release


class PublicPayloadTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def geocoder(self):
        (self.root / "addresses.sqlite").write_bytes(b"SQLite format 3\x00fixture")
        (self.root / "sources.sha256").write_text("".join(
            "a" * 64 + "  " + name + ".osm.pbf\n"
            for name in ("poland", "warsaw", "berlin", "kyiv", "krakow")
        ))

    def graph(self):
        for name in ("city.osrm.properties", "city.osrm.mldgr", "city.osrm.partition"):
            (self.root / name).write_bytes(name.encode())
        manifest = self.root / "graph-files.sha256"
        manifest.write_text("".join(
            f"{release.sha256(p)}  /data/{p.name}\n" for p in sorted(self.root.iterdir())
        ))
        (self.root / "graph-revision.sha256").write_text(release.sha256(manifest) + "\n")
        (self.root / "source.sha256").write_text("a" * 64 + "  /data/city.osm.pbf\n")

    def test_only_exact_geocoder_files_allowed(self):
        self.geocoder()
        self.assertEqual(len(release.validate_payload("geocoder", self.root)), 2)
        (self.root / "private.py").write_text("must not publish")
        with self.assertRaises(ValueError):
            release.validate_payload("geocoder", self.root)

    def test_symlink_is_rejected(self):
        self.geocoder()
        db = self.root / "addresses.sqlite"
        db.unlink()
        db.symlink_to(self.root / "sources.sha256")
        with self.assertRaises(ValueError):
            release.validate_payload("geocoder", self.root)

    def test_graph_integrity_and_corruption(self):
        self.graph()
        release.validate_payload("poland", self.root)
        (self.root / "city.osrm.mldgr").write_bytes(b"corrupt")
        with self.assertRaises(ValueError):
            release.validate_payload("poland", self.root)

    def test_archive_has_pinned_part_manifest(self):
        self.geocoder()
        files = release.validate_payload("geocoder", self.root)
        with tempfile.TemporaryDirectory() as output:
            target = Path(output)
            digest = release.archive(self.root, files, target)
            manifest = target / "SHA256SUMS"
            self.assertEqual(digest, hashlib.sha256(manifest.read_bytes()).hexdigest())
            part = target / "data.tar.gz.part-000"
            self.assertEqual(manifest.read_text(), f"{release.sha256(part)}  {part.name}\n")


if __name__ == "__main__":
    unittest.main()
