"""selcheck: what a deployed contract actually contains, from a public RPC."""

__version__ = "0.1.0"

from .keccak import keccak256, keccak256_hex
from .proxy import describe_proxy, eip1167_target
from .selectors import find_selector, normalize_signature, selector

__all__ = [
    "keccak256",
    "keccak256_hex",
    "selector",
    "find_selector",
    "normalize_signature",
    "describe_proxy",
    "eip1167_target",
    "__version__",
]
