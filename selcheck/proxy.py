"""Resolve what actually runs behind an address: EIP-1967 proxies and EIP-1167 clones.

The point is to answer the question before reading any logic: the address in a
report is almost never the contract that holds the code. EIP-1967 stores the
implementation in a fixed slot, EIP-1167 clones embed the target in a 45-byte
stub. Both are detected here from storage and code alone, without a block
explorer.
"""

from typing import Dict, Optional

# keccak256("eip1967.proxy.implementation") - 1
EIP1967_IMPLEMENTATION_SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
# keccak256("eip1967.proxy.admin") - 1
EIP1967_ADMIN_SLOT = "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103"
# keccak256("eip1967.proxy.beacon") - 1
EIP1967_BEACON_SLOT = "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50"

# keccak256("org.zeppelinos.proxy.implementation"), the pre-EIP-1967 slot that
# OpenZeppelin's 2.x proxies used and that older deployments still carry.
ZEPPELINOS_IMPLEMENTATION_SLOT = "0x7050c9e0f4ca769c69bd3a8ef740bc37934f8e2c036e5a723fd8ee048ed3f8c3"

_EIP1167_PREFIX = bytes.fromhex("363d3d373d3d3d363d73")
_EIP1167_SUFFIX = bytes.fromhex("5af43d82803e903d91602b57fd5bf3")


def word_to_address(word: str) -> Optional[str]:
    """Take a 32-byte storage word as hex and return the address it holds, or None.

    A slot that was never written reads as zero, and an address of zero is not a
    proxy target: it is an unset slot.
    """
    cleaned = word[2:] if word.startswith("0x") else word
    if len(cleaned) < 64:
        return None
    candidate = cleaned[-40:]
    if int(candidate, 16) == 0:
        return None
    return "0x" + candidate.lower()


def eip1167_target(code: bytes) -> Optional[str]:
    """Return the clone target if `code` is an EIP-1167 minimal proxy stub."""
    if len(code) != 45:
        return None
    if not code.startswith(_EIP1167_PREFIX):
        return None
    if not code.endswith(_EIP1167_SUFFIX):
        return None
    return "0x" + code[10:30].hex()


def is_empty(code: bytes) -> bool:
    """True when there is no code at the address, i.e. an EOA or an undeployed clone."""
    return len(code) == 0


def describe_proxy(code: bytes, storage: Dict[str, str]) -> Dict[str, object]:
    """Summarise what an address is, from its code and a few storage words.

    `storage` is keyed by slot hex, exactly the three EIP-1967 slots plus the
    ZeppelinOS one. Missing keys are treated as unset.
    """
    result: Dict[str, object] = {
        "code_size": len(code),
        "kind": "contract",
        "implementation": None,
        "admin": None,
        "beacon": None,
    }
    if is_empty(code):
        result["kind"] = "no-code"
        return result

    clone = eip1167_target(code)
    if clone is not None:
        result["kind"] = "eip1167-clone"
        result["implementation"] = clone
        return result

    implementation = word_to_address(storage.get(EIP1967_IMPLEMENTATION_SLOT, "0x"))
    admin = word_to_address(storage.get(EIP1967_ADMIN_SLOT, "0x"))
    beacon = word_to_address(storage.get(EIP1967_BEACON_SLOT, "0x"))

    if implementation is None:
        implementation = word_to_address(storage.get(ZEPPELINOS_IMPLEMENTATION_SLOT, "0x"))
        if implementation is not None:
            result["kind"] = "zeppelinos-proxy"

    if implementation is not None and result["kind"] == "contract":
        result["kind"] = "eip1967-proxy"
    if beacon is not None:
        result["kind"] = "eip1967-beacon-proxy"

    result["implementation"] = implementation
    result["admin"] = admin
    result["beacon"] = beacon
    return result
