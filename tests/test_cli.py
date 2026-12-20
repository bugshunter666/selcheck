"""End-to-end tests against a fake JSON-RPC server on localhost.

No test in this suite touches the network. The server speaks just enough
JSON-RPC for the two commands that read a chain, and every case that matters is
a fixture: code with a selector, code without it, empty code, an EIP-1967 slot,
a clone stub, a code body with DELEGATECALL and no slot, and an RPC that fails.
"""

import io
import json
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from selcheck.cli import main
from selcheck.proxy import EIP1967_ADMIN_SLOT, EIP1967_IMPLEMENTATION_SLOT

IMPLEMENTATION = "0x1234567890abcdef1234567890abcdef12345678"


def word(address: str) -> str:
    return "0x" + "0" * 24 + address[2:]


class FakeNode:
    """A JSON-RPC server that answers from fixtures."""

    def __init__(self, code: bytes = b"", storage: dict = None, fail: bool = False):
        self.code = code
        self.storage = storage or {}
        self.fail = fail
        self.requests = []
        node = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("content-length", "0"))
                request = json.loads(self.rfile.read(length) or b"{}")
                node.requests.append(request)

                if node.fail:
                    body = json.dumps({"jsonrpc": "2.0", "id": request.get("id"), "error": {"code": -32000, "message": "boom"}})
                else:
                    method = request.get("method")
                    params = request.get("params") or []
                    if method == "eth_chainId":
                        result = "0x1"
                    elif method == "eth_getCode":
                        result = "0x" + node.code.hex()
                    elif method == "eth_getStorageAt":
                        result = node.storage.get(params[1], "0x" + "00" * 32)
                    else:
                        result = None
                    body = json.dumps({"jsonrpc": "2.0", "id": request.get("id"), "result": result})

                payload = body.encode()
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *args):  # keep the test output clean
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class SelectorCommands(unittest.TestCase):
    def test_sel(self):
        code, out, _ = run(["sel", "transfer(address,uint256)"])
        self.assertEqual(code, 0)
        self.assertIn("0xa9059cbb", out)

    def test_topic(self):
        code, out, _ = run(["topic", "Transfer(address,address,uint256)"])
        self.assertEqual(code, 0)
        self.assertIn("0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef", out)

    def test_json(self):
        code, out, _ = run(["sel", "--json", "balanceOf(address)"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)[0]["selector"], "0x70a08231")


class CheckCommand(unittest.TestCase):
    def test_present_exits_zero_and_reports_offsets(self):
        code_bytes = bytes.fromhex("608060405263a9059cbb14")
        with FakeNode(code=code_bytes) as node:
            code, out, _ = run(["check", "--rpc", node.url, "--address", "0x" + "11" * 20, "--sig", "transfer(address,uint256)"])
        self.assertEqual(code, 0)
        self.assertIn("present", out)
        self.assertIn("bytes 6", out)

    def test_absent_exits_one(self):
        with FakeNode(code=bytes.fromhex("6080604052")) as node:
            code, out, _ = run(["check", "--rpc", node.url, "--address", "0x" + "11" * 20, "--sig", "transfer(address,uint256)"])
        self.assertEqual(code, 1)
        self.assertIn("absent", out)

    def test_one_present_one_absent_exits_one(self):
        code_bytes = bytes.fromhex("63a9059cbb")
        with FakeNode(code=code_bytes) as node:
            code, _, _ = run(
                [
                    "check",
                    "--rpc",
                    node.url,
                    "--address",
                    "0x" + "11" * 20,
                    "--sig",
                    "transfer(address,uint256)",
                    "--sig",
                    "approve(address,uint256)",
                ]
            )
        self.assertEqual(code, 1)

    def test_no_code(self):
        with FakeNode(code=b"") as node:
            code, out, _ = run(["check", "--rpc", node.url, "--address", "0x" + "11" * 20, "--sig", "totalSupply()"])
        self.assertEqual(code, 1)
        self.assertIn("no code", out)

    def test_json_shape(self):
        with FakeNode(code=bytes.fromhex("63a9059cbb")) as node:
            code, out, _ = run(
                ["check", "--json", "--rpc", node.url, "--address", "0x" + "11" * 20, "--sig", "transfer(address,uint256)"]
            )
        payload = json.loads(out)
        self.assertEqual(code, 0)
        self.assertEqual(payload["chain_id"], 1)
        self.assertEqual(payload["results"][0]["offsets"], [1])
        self.assertTrue(payload["results"][0]["present"])

    def test_rpc_failure_exits_two(self):
        with FakeNode(fail=True) as node:
            code, _, err = run(["check", "--rpc", node.url, "--address", "0x" + "11" * 20, "--sig", "totalSupply()"])
        self.assertEqual(code, 2)
        self.assertIn("error:", err)

    def test_missing_signature_is_a_usage_error(self):
        code, _, _ = run(["check", "--rpc", "http://127.0.0.1:1", "--address", "0x" + "11" * 20])
        self.assertEqual(code, 2)


class ProxyCommand(unittest.TestCase):
    def test_eip1967(self):
        storage = {EIP1967_IMPLEMENTATION_SLOT: word(IMPLEMENTATION), EIP1967_ADMIN_SLOT: word("0x" + "ab" * 20)}
        with FakeNode(code=bytes.fromhex("6080604052"), storage=storage) as node:
            code, out, _ = run(["proxy", "--rpc", node.url, "--address", "0x" + "22" * 20])
        self.assertEqual(code, 0)
        self.assertIn("eip1967-proxy", out)
        self.assertIn(IMPLEMENTATION, out)

    def test_clone(self):
        stub = bytes.fromhex("363d3d373d3d3d363d73" + IMPLEMENTATION[2:] + "5af43d82803e903d91602b57fd5bf3")
        with FakeNode(code=stub) as node:
            code, out, _ = run(["proxy", "--rpc", node.url, "--address", "0x" + "22" * 20])
        self.assertEqual(code, 0)
        self.assertIn("eip1167-clone", out)

    def test_unresolved_delegatecall_is_named(self):
        with FakeNode(code=bytes.fromhex("6080604052f4")) as node:
            code, out, _ = run(["proxy", "--rpc", node.url, "--address", "0x" + "22" * 20])
        self.assertEqual(code, 0)
        self.assertIn("cannot resolve", out)

    def test_no_code(self):
        with FakeNode(code=b"") as node:
            code, out, _ = run(["proxy", "--rpc", node.url, "--address", "0x" + "22" * 20])
        self.assertEqual(code, 1)
        self.assertIn("no code", out)

    def test_json(self):
        storage = {EIP1967_IMPLEMENTATION_SLOT: word(IMPLEMENTATION)}
        with FakeNode(code=bytes.fromhex("6080604052"), storage=storage) as node:
            code, out, _ = run(["proxy", "--json", "--rpc", node.url, "--address", "0x" + "22" * 20])
        payload = json.loads(out)
        self.assertEqual(payload["kind"], "eip1967-proxy")
        self.assertEqual(payload["implementation"], IMPLEMENTATION)


if __name__ == "__main__":
    unittest.main()
