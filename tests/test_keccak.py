"""Keccak-256 is checked two ways: published vectors, and the permutation itself.

The second check matters more than the first. A handful of short vectors only
exercise a single absorption block, so a mistake in the sponge or in the
permutation's later rounds can survive them. Building SHA3-256 on top of the
same permutation and comparing against `hashlib.sha3_256` exercises multi-block
input and every round, against an implementation nobody in this repository wrote.
"""

import hashlib
import unittest

from selcheck.keccak import _RATE_BYTES, _keccak_f1600, keccak256, keccak256_hex


def _sha3_256(data: bytes) -> bytes:
    """SHA3-256 built on selcheck's permutation, with NIST padding (0x06)."""
    padded = bytearray(data)
    padded.append(0x06)
    while len(padded) % _RATE_BYTES != 0:
        padded.append(0x00)
    padded[-1] |= 0x80

    state = [0] * 25
    for offset in range(0, len(padded), _RATE_BYTES):
        block = padded[offset : offset + _RATE_BYTES]
        for lane in range(_RATE_BYTES // 8):
            state[lane] ^= int.from_bytes(block[lane * 8 : lane * 8 + 8], "little")
        _keccak_f1600(state)

    out = bytearray()
    while len(out) < 32:
        for lane in range(_RATE_BYTES // 8):
            out.extend(state[lane].to_bytes(8, "little"))
        if len(out) < 32:
            _keccak_f1600(state)
    return bytes(out[:32])


class PublishedVectors(unittest.TestCase):
    def test_empty_string(self):
        self.assertEqual(
            keccak256_hex(b""),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
        )

    def test_abc(self):
        self.assertEqual(
            keccak256_hex(b"abc"),
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45",
        )

    def test_quick_brown_fox(self):
        self.assertEqual(
            keccak256_hex(b"The quick brown fox jumps over the lazy dog"),
            "4d741b6f1eb29cb2a9b9911c82f56fa8d73b04959d3d9d222895df6c0b28aa15",
        )

    def test_transfer_selector(self):
        self.assertEqual(keccak256_hex(b"transfer(address,uint256)")[:8], "a9059cbb")

    def test_balance_of_selector(self):
        self.assertEqual(keccak256_hex(b"balanceOf(address)")[:8], "70a08231")

    def test_transfer_event_topic(self):
        self.assertEqual(
            keccak256_hex(b"Transfer(address,address,uint256)"),
            "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
        )


class PermutationAgainstHashlib(unittest.TestCase):
    """The permutation and sponge, validated by building SHA3-256 with them."""

    def test_matches_hashlib_across_block_boundaries(self):
        for length in (0, 1, 31, 32, 55, 56, 63, 64, 135, 136, 137, 271, 272, 500, 1024):
            payload = bytes((index * 37 + 11) % 256 for index in range(length))
            with self.subTest(length=length):
                self.assertEqual(_sha3_256(payload), hashlib.sha3_256(payload).digest())


class Interface(unittest.TestCase):
    def test_returns_32_bytes(self):
        self.assertEqual(len(keccak256(b"anything")), 32)

    def test_rejects_text(self):
        with self.assertRaises(TypeError):
            keccak256("not bytes")  # type: ignore[arg-type]

    def test_accepts_bytearray(self):
        self.assertEqual(keccak256(bytearray(b"abc")), keccak256(b"abc"))


if __name__ == "__main__":
    unittest.main()
