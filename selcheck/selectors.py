"""Function selectors: from a signature string to the 4 bytes a contract dispatches on."""

import re
from typing import List

from .keccak import keccak256

_SELECTOR_RE = re.compile(r"^[0-9a-fA-F]{8}$")
_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")


def normalize_signature(signature: str) -> str:
    """Clean up a signature enough to hash it the way Solidity does.

    Accepts `transfer(address,uint256)`, `function transfer(address,uint256)`,
    `transfer(address, uint256)`, and a signature with a trailing `external` or
    `returns (...)` clause pasted from source. Internal spacing is removed
    because `keccak256("transfer(address, uint256)")` is a different selector
    from the correct one, and that mistake is silent.
    """
    text = signature.strip()
    text = re.sub(r"^(function\s+)", "", text)
    text = re.sub(r"\s+(external|public|internal|private|view|pure|payable|nonpayable)\b.*$", "", text)
    text = re.sub(r"\breturns\s*\(.*$", "", text)
    text = re.sub(r"\s+", "", text)
    if not text.endswith(")") or "(" not in text:
        raise ValueError(f"not a function signature: {signature!r}")
    return text


def selector(signature: str) -> str:
    """Return the 4-byte selector as 0x-prefixed lowercase hex."""
    return "0x" + keccak256(normalize_signature(signature).encode()).hex()[:8]


def is_selector(value: str) -> bool:
    return bool(_SELECTOR_RE.match(value[2:] if value.startswith("0x") else value))


def is_address(value: str) -> bool:
    return bool(_ADDRESS_RE.match(value))


def find_selector(code: bytes, selector_hex: str) -> List[int]:
    """Offsets in `code` where the selector's four bytes appear.

    Solidity's dispatcher compares the selector as a PUSH4 immediate, so the
    bytes appear literally in the runtime code. An offset of 0 is still a match:
    some hand-written dispatchers open with the compare. An empty list means the
    function is not in this code at all, which is the answer to "is the fix
    deployed".
    """
    raw = bytes.fromhex(selector_hex[2:] if selector_hex.startswith("0x") else selector_hex)
    if len(raw) != 4:
        raise ValueError(f"not a 4-byte selector: {selector_hex!r}")

    offsets = []
    start = code.find(raw)
    while start != -1:
        offsets.append(start)
        start = code.find(raw, start + 1)
    return offsets


def code_size(code: bytes) -> int:
    return len(code)
