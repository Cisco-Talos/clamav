"""Regression tests for the release SBOM generator."""

import tempfile
import unittest
from pathlib import Path
from zipfile import ZipFile

import sbom


class ReleaseSbomTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)

    def test_rebuild_preserves_unchanged_document_and_package_matches(self):
        output = self.directory / "sbom.spdx.json"
        sbom.write_inventory(output, sbom.document("1.6.0", "Windows"))
        installed = output.read_bytes()
        sbom.write_inventory(output, sbom.document("1.6.0", "Windows"))
        self.assertEqual(output.read_bytes(), installed)

        archive = self.directory / "clamav.zip"
        with ZipFile(archive, "w") as package:
            package.writestr("clamav/sbom.spdx.json", installed)
        sbom.bind_artifact(archive, output)
        record = sbom.read_json(self.directory / "clamav.zip.sbom-digests.json")
        self.assertEqual(record["artifactSha256"], sbom.digest(archive))

        sbom.write_inventory(output, sbom.document("1.6.1", "Windows"))
        with self.assertRaisesRegex(ValueError, "does not match"):
            sbom.bind_artifact(archive, output)

    def test_native_selection_uses_link_maps_and_checks_selected_files(self):
        inventory_path = self.directory / "sbom.spdx.json"
        inventory = sbom.document("test", "Mussels")
        inventory["packages"] = [
            sbom.package("SPDXRef-Zlib", "libz", "1.3"),
            sbom.package("SPDXRef-Check", "libcheck", "0.15.2"),
        ]
        sbom.write_json(inventory_path, inventory)
        library = self.directory / "libz.a"
        library.write_bytes(b"archive")
        sbom.write_json(self.directory / "sbom.native.json", {
            "sbomSha256": sbom.digest(inventory_path),
            "files": {library.name: {"package": "SPDXRef-Zlib", "sha256": sbom.digest(library)}},
        })
        link_map = self.directory / "link.map"
        link_map.write_text(f"{library}(example.o)\n", encoding="utf-8")

        release = sbom.document("1.6.0", "Linux")
        sbom.add_native(release, [], inventory_path, [link_map])
        self.assertEqual({item["name"] for item in release["packages"]}, {"ClamAV", "libz"})
        library.write_bytes(b"substituted archive")
        with self.assertRaisesRegex(ValueError, "mismatched"):
            sbom.add_native(release, [], inventory_path, [link_map])
        link_map.write_text("[ 10] /different/host-static/libz.a(example.o)\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Expected a library from the Mussels bundle"):
            sbom.add_native(release, [], inventory_path, [link_map])


if __name__ == "__main__":
    unittest.main()
