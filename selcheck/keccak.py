"""Keccak-256, the hash Ethereum uses for function selectors and storage slots.

This is the pre-standardisation Keccak (padding byte 0x01), not NIST SHA3-256
(padding byte 0x06). The two produce different digests and only the former is
what `bytes4(keccak256("transfer(address,uint256)"))` means on chain.

Implemented here in pure Python so the tool has no dependencies at all: no
`pycryptodome`, no `eth-hash`, no build step. It is not constant time and it is
not meant for secrets; it exists to hash a few dozen short strings.
"""

from typing import List

MASK = (1 << 64) - 1

_ROUND_CONSTANTS = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)

# Rotation offsets, indexed [x][y].
_ROTATIONS = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)

_RATE_BYTES = 136  # 1088-bit rate for a 256-bit output


def _rotl(value: int, shift: int) -> int:
    if shift == 0:
        return value & MASK
    return ((value << shift) | (value >> (64 - shift))) & MASK


def _keccak_f1600(state: List[int]) -> None:
    """The permutation, in place, over 25 lanes held as a flat list."""
    for round_index in range(24):
        # theta
        c = [
            state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
            for x in range(5)
        ]
        d = [c[(x - 1) % 5] ^ _rotl(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] ^= d[x]

        # rho and pi: lane (x, y) rotates to (y, 2x + 3y)
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl(state[x + 5 * y], _ROTATIONS[x][y])

        # chi
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] = b[x + 5 * y] ^ ((~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y])

        # iota
        state[0] ^= _ROUND_CONSTANTS[round_index]


def keccak256(data: bytes) -> bytes:
    """Return the 32-byte Keccak-256 digest of `data`."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("keccak256 expects bytes")

    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % _RATE_BYTES != 0:
        padded.append(0x00)
    # The final bit is set inside the last byte of the block, which is also the
    # domain byte when the message length is exactly one byte short of a block.
    # Padding that case with a whole extra block instead changes the digest.
    padded[-1] |= 0x80

    state = [0] * 25
    for offset in range(0, len(padded), _RATE_BYTES):
        block = padded[offset : offset + _RATE_BYTES]
        for lane in range(_RATE_BYTES // 8):
            state[lane] ^= int.from_bytes(block[lane * 8 : lane * 8 + 8], "little")
        _keccak_f1600(state)

    output = bytearray()
    while len(output) < 32:
        for lane in range(_RATE_BYTES // 8):
            output.extend(state[lane].to_bytes(8, "little"))
        if len(output) < 32:
            _keccak_f1600(state)
    return bytes(output[:32])


def keccak256_hex(data: bytes) -> str:
    """Hex digest without the 0x prefix."""
    return keccak256(data).hex()
