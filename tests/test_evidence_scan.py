from __future__ import annotations

import bz2
import gzip
import json
import lzma
import subprocess
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
sys.path.insert(0, str(TOOLS))
import evidence_scan  # noqa: E402


class EmbeddedStreamTests(unittest.TestCase):
    payload = b"key schedule: seed is derived from independently verified evidence\n"

    def unpack_only(self, blob: bytes) -> list[dict]:
        return evidence_scan.scan_blob(
            blob,
            source="unit-test.bin",
            max_out=1024 * 1024,
            max_depth=2,
            out_dir=None,
        )

    def test_zlib_at_nonzero_offset_with_readable_excerpt(self) -> None:
        packed = b"\x91\x42opaque-prefix" + zlib.compress(self.payload) + b"trailing"
        hits = self.unpack_only(packed)
        self.assertTrue(any(x["kind"] == "zlib" and x["decompressed_len"] == len(self.payload) for x in hits))
        hit = next(x for x in hits if x["kind"] == "zlib")
        self.assertIn("key schedule", hit["text_excerpt"])
        self.assertEqual(hit["offset"], 15)  # len(b"\x91\x42opaque-prefix")

    def test_gzip_bz2_xz(self) -> None:
        for kind, packed in (
            ("gzip", gzip.compress(self.payload)),
            ("bz2", bz2.compress(self.payload)),
            ("xz", lzma.compress(self.payload)),
        ):
            with self.subTest(kind=kind):
                hits = self.unpack_only(b"prefix" + packed + b"suffix")
                self.assertTrue(any(x["kind"] == kind and x["offset"] == 6 for x in hits))

    def test_optional_zstd(self) -> None:
        try:
            from compression import zstd
        except ImportError:
            self.skipTest("stdlib zstd unavailable")
        packed = zstd.compress(self.payload)
        hits = self.unpack_only(b"prefix" + packed + b"suffix")
        self.assertTrue(any(x["kind"] == "zstd" and x["offset"] == 6 for x in hits))

    def test_recursive_nested_stream(self) -> None:
        packed = gzip.compress(b"cover" + zlib.compress(self.payload))
        hits = self.unpack_only(b"prefix" + packed + b"suffix")
        outer = next(x for x in hits if x["kind"] == "gzip")
        self.assertTrue(any(x["kind"] == "zlib" and x["decompressed_len"] == len(self.payload) for x in outer["nested"]))

    def test_triage_reports_decoded_stream_automatically(self) -> None:
        blob = b"\x91\x42opaque-prefix" + zlib.compress(self.payload) + b"trailing"
        with tempfile.TemporaryDirectory() as td:
            sample = Path(td) / "sample.bin"
            sample.write_bytes(blob)
            proc = subprocess.run(
                [sys.executable, "-I", str(TOOLS / "ctfkit.py"), "triage", str(sample)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
            )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = json.loads(proc.stdout)
        hits = report["embedded_compressed_streams"]
        zlib_hit = next(x for x in hits if x["kind"] == "zlib")
        self.assertEqual(zlib_hit["offset"], 15)
        self.assertEqual(zlib_hit["decompressed_len"], len(self.payload))
        self.assertIn("key schedule", zlib_hit["text_excerpt"])
        self.assertIn("stream_scan_hint", report)


if __name__ == "__main__":
    unittest.main()
