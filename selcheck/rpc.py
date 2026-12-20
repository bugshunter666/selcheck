"""A minimal JSON-RPC client: three methods, no dependencies, no retries that hide errors."""

import json
import urllib.error
import urllib.request
from typing import Any, List

DEFAULT_TIMEOUT = 20


class RpcError(RuntimeError):
    """Raised when the node answers with an error object or an unreadable body."""


def call(url: str, method: str, params: List[Any], timeout: int = DEFAULT_TIMEOUT) -> Any:
    """Perform one JSON-RPC call and return its `result`.

    An HTTP 403 from a public endpoint is common and is reported as-is: the
    message names the endpoint, because "it did not work" is not actionable and
    the fix is usually a different URL, not a code change.
    """
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    request = urllib.request.Request(
        url,
        data=payload,
        headers={"content-type": "application/json", "user-agent": "selcheck"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read()
    except urllib.error.HTTPError as error:
        raise RpcError(f"{url} answered HTTP {error.code} for {method}") from error
    except urllib.error.URLError as error:
        raise RpcError(f"could not reach {url}: {error.reason}") from error

    try:
        decoded = json.loads(body)
    except ValueError as error:
        raise RpcError(f"{url} returned a body that is not JSON for {method}") from error

    if "error" in decoded:
        raise RpcError(f"{url} returned an error for {method}: {decoded['error']}")
    if "result" not in decoded:
        raise RpcError(f"{url} returned no result for {method}")
    return decoded["result"]


def get_code(url: str, address: str, timeout: int = DEFAULT_TIMEOUT) -> bytes:
    """Runtime bytecode at `address`, as bytes. Empty bytes means no code."""
    result = call(url, "eth_getCode", [address, "latest"], timeout)
    return bytes.fromhex(result[2:] if result.startswith("0x") else result)


def get_storage(url: str, address: str, slot: str, timeout: int = DEFAULT_TIMEOUT) -> str:
    """One storage word, as 0x-prefixed hex."""
    return call(url, "eth_getStorageAt", [address, slot, "latest"], timeout)


def chain_id(url: str, timeout: int = DEFAULT_TIMEOUT) -> int:
    """Chain id of the endpoint, so a report can name the chain it read."""
    return int(call(url, "eth_chainId", [], timeout), 16)
