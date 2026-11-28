# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

import base64
import gzip
import hashlib
import json
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

import zstandard

from .blocks import BLOCK, CorruptBlock, decode, load_block
from .models import Image, ImageBlock

VECTORS = Path(__file__).parent / "testdata" / "zstd_vectors.json"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def unsized(data, **params):
    """A frame without a content size, as a streaming encoder writes it."""
    cparams = zstandard.ZstdCompressionParameters.from_level(3, **params)
    encoder = zstandard.ZstdCompressor(compression_params=cparams).compressobj()
    return encoder.compress(data) + encoder.flush()


class TestZstd(TestCase):
    def refused(self, frame, size, digest):
        with self.assertRaises(CorruptBlock):
            decode(frame, "zstd", size, digest)

    def test_decode_go_vectors(self):
        vectors = json.loads(VECTORS.read_text())
        self.assertEqual([v["size"] for v in vectors], [1, 4096, BLOCK, BLOCK, BLOCK])
        for v in vectors:
            frame = base64.b64decode(v["frame_b64"])
            data = decode(frame, "zstd", v["size"], v["plain_sha256"])
            self.assertEqual((len(data), sha(data)), (v["size"], v["plain_sha256"]))
            # the stored length and the id stay part of the check
            self.refused(frame, v["size"] + 1, v["plain_sha256"])
            self.refused(frame, v["size"], "0" * 64)

    def test_window_above_2mib_refused(self):
        data = b"window" * 1000
        frame = unsized(data, window_log=23)
        self.assertEqual(zstandard.get_frame_parameters(frame).window_size, 4 * BLOCK)
        self.refused(frame, len(data), sha(data))
        # the same bytes within the window decode
        self.assertEqual(
            decode(unsized(data, window_log=21), "zstd", len(data), sha(data)), data
        )

    def test_declared_content_size_above_block_refused(self):
        data = b"x" * (BLOCK + 1)
        frame = zstandard.ZstdCompressor(level=3).compress(data)
        self.refused(frame, BLOCK, sha(data[:BLOCK]))
        # a declared size above the stored block length, and an empty frame
        self.refused(zstandard.ZstdCompressor(level=3).compress(b"ab"), 1, sha(b"a"))
        self.refused(zstandard.ZstdCompressor(level=3).compress(b""), 1, sha(b""))

    def test_expanding_frame_without_size_refused(self):
        bomb = unsized(bytes(BLOCK))
        self.assertEqual(
            zstandard.get_frame_parameters(bomb).content_size,
            zstandard.CONTENTSIZE_UNKNOWN,
        )
        self.assertLess(len(bomb), 1024)
        self.refused(bomb, 4096, sha(bytes(4096)))
        self.assertEqual(decode(bomb, "zstd", BLOCK, sha(bytes(BLOCK))), bytes(BLOCK))

    def test_two_frames_refused(self):
        frame = zstandard.ZstdCompressor(level=3).compress(b"half")
        self.refused(frame + frame, 8, sha(b"halfhalf"))
        self.refused(frame + b"\x00", 4, sha(b"half"))
        skip = b"\x50\x2a\x4d\x18" + (4).to_bytes(4, "little") + b"skip"
        self.refused(skip + frame, 4, sha(b"half"))
        for junk in (b"", b"junk", frame[:-1]):
            self.refused(junk, 4, sha(b"half"))

    def test_gzip_and_none_unchanged(self):
        data = b"dense block" * 100
        self.assertEqual(
            decode(gzip.compress(data), "gzip", len(data), sha(data)), data
        )
        self.assertEqual(decode(data, "none", len(data), sha(data)), data)
        self.assertEqual(decode(data, "", len(data), sha(data)), data)
        with self.assertRaises(CorruptBlock):
            decode(gzip.compress(data)[:-4], "gzip", len(data), sha(data))
        with self.assertRaises(CorruptBlock):
            decode(gzip.compress(data + b"x"), "gzip", len(data), sha(data))
        # a zstd frame is not a gzip block
        with self.assertRaises(CorruptBlock):
            decode(zstandard.compress(data), "gzip", len(data), sha(data))

    def test_block_codec_empty_reads_image_compression(self):
        data = b"stored block" * 50
        image = Image(compression="gzip", network_mode="internet")
        for codec, stored in (
            ("", gzip.compress(data)),
            ("gzip", gzip.compress(data)),
            ("zstd", zstandard.ZstdCompressor(level=3).compress(data)),
            ("none", data),
        ):
            row = ImageBlock(
                codec=codec,
                size=len(data),
                stored_size=len(stored),
                digest=sha(data),
                destination="images",
            )
            with patch("imaging.blocks.read_twice", return_value=stored):
                self.assertEqual(load_block(image, row), data, codec)
        # an empty codec on a zstd point reads zstd
        image.compression = "zstd"
        stored = zstandard.ZstdCompressor(level=3).compress(data)
        row = ImageBlock(
            codec="", size=len(data), stored_size=len(stored), digest=sha(data)
        )
        with patch("imaging.blocks.read_twice", return_value=stored):
            self.assertEqual(load_block(image, row), data)
        with patch("imaging.blocks.read_twice", return_value=gzip.compress(data)):
            with self.assertRaises(CorruptBlock):
                load_block(image, row)
