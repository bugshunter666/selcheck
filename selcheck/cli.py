"""Command line entry point.

Exit codes are part of the interface, because this is meant to be used in a
script that decides something:

    0  the selector is present, or the command succeeded
    1  the selector is not present, or there is no code at the address
    2  usage error, or the RPC call failed
"""

import argparse
import json
import sys
from typing import Dict, List, Optional

from . import rpc
from .proxy import (
    EIP1967_ADMIN_SLOT,
    EIP1967_BEACON_SLOT,
    EIP1967_IMPLEMENTATION_SLOT,
    ZEPPELINOS_IMPLEMENTATION_SLOT,
    describe_proxy,
)
from .selectors import find_selector, normalize_signature, selector

EXIT_PRESENT = 0
EXIT_ABSENT = 1
EXIT_USAGE = 2

# bytes4(keccak256("diamondCut((address,uint8,bytes4[])[],address,bytes)"))
DIAMOND_CUT_SELECTOR = "0x1f931c1c"
DELEGATECALL_OPCODE = 0xF4


def _selector_of(signature: str) -> str:
    return selector(signature)


def _topic_of(event_signature: str) -> str:
    from .keccak import keccak256

    return "0x" + keccak256(normalize_signature(event_signature).encode()).hex()


def cmd_sel(args: argparse.Namespace) -> int:
    rows = [{"signature": normalize_signature(s), "selector": _selector_of(s)} for s in args.signatures]
    if args.json:
        print(json.dumps(rows, indent=2))
    else:
        for row in rows:
            print(f"{row['selector']}  {row['signature']}")
    return EXIT_PRESENT


def cmd_topic(args: argparse.Namespace) -> int:
    rows = [{"signature": normalize_signature(s), "topic": _topic_of(s)} for s in args.signatures]
    if args.json:
        print(json.dumps(rows, indent=2))
    else:
        for row in rows:
            print(f"{row['topic']}  {row['signature']}")
    return EXIT_PRESENT


def cmd_check(args: argparse.Namespace) -> int:
    try:
        code = rpc.get_code(args.rpc, args.address, args.timeout)
        chain = rpc.chain_id(args.rpc, args.timeout)
    except rpc.RpcError as error:
        print(f"error: {error}", file=sys.stderr)
        return EXIT_USAGE

    rows = []
    any_absent = False
    for signature in args.sig:
        sel = _selector_of(signature)
        offsets = find_selector(code, sel)
        present = bool(offsets)
        any_absent = any_absent or not present
        rows.append(
            {
                "signature": normalize_signature(signature),
                "selector": sel,
                "present": present,
                "offsets": offsets,
            }
        )

    if args.json:
        print(
            json.dumps(
                {
                    "chain_id": chain,
                    "address": args.address.lower(),
                    "code_size": len(code),
                    "results": rows,
                },
                indent=2,
            )
        )
    else:
        print(f"chain {chain}  {args.address.lower()}  {len(code)} bytes of runtime code")
        for row in rows:
            if row["present"]:
                where = ", ".join(str(o) for o in row["offsets"])
                print(f"  present  {row['selector']}  {row['signature']}  (matches at bytes {where})")
            else:
                print(f"  absent   {row['selector']}  {row['signature']}")
        if len(code) == 0:
            print("  no code at this address: nothing is deployed here")

    return EXIT_ABSENT if any_absent else EXIT_PRESENT


def cmd_proxy(args: argparse.Namespace) -> int:
    try:
        code = rpc.get_code(args.rpc, args.address, args.timeout)
        chain = rpc.chain_id(args.rpc, args.timeout)
        storage = {}
        for slot in (
            EIP1967_IMPLEMENTATION_SLOT,
            EIP1967_ADMIN_SLOT,
            EIP1967_BEACON_SLOT,
            ZEPPELINOS_IMPLEMENTATION_SLOT,
        ):
            storage[slot] = rpc.get_storage(args.rpc, args.address, slot, args.timeout)
    except rpc.RpcError as error:
        print(f"error: {error}", file=sys.stderr)
        return EXIT_USAGE

    summary = describe_proxy(code, storage)
    notes: List[str] = []
    if summary["kind"] == "no-code":
        notes.append("no code at this address: an EOA, or a counterfactual clone that was never deployed")
    elif summary["kind"] == "contract":
        if DELEGATECALL_OPCODE in code:
            notes.append(
                "the code contains DELEGATECALL but no EIP-1967 slot is set: this may be a custom proxy, "
                "a diamond, or a contract that calls libraries. This tool cannot resolve it."
            )
        if find_selector(code, DIAMOND_CUT_SELECTOR):
            notes.append(
                "diamondCut is present, so this is likely an EIP-2535 diamond: the implementation is "
                "per selector and lives in the diamond's facet mapping, which this tool does not read."
            )
    if summary["beacon"] is not None:
        notes.append(
            f"beacon proxy: the implementation lives behind {summary['beacon']}; call implementation() "
            "on that beacon to get it. This tool does not follow the beacon."
        )

    if args.json:
        print(
            json.dumps(
                {
                    "chain_id": chain,
                    "address": args.address.lower(),
                    "code_size": summary["code_size"],
                    "kind": summary["kind"],
                    "implementation": summary["implementation"],
                    "admin": summary["admin"],
                    "beacon": summary["beacon"],
                    "notes": notes,
                },
                indent=2,
            )
        )
    else:
        print(f"chain {chain}  {args.address.lower()}  {summary['code_size']} bytes of runtime code")
        print(f"  kind            {summary['kind']}")
        if summary["implementation"]:
            print(f"  implementation  {summary['implementation']}")
        if summary["admin"]:
            print(f"  admin           {summary['admin']}")
        if summary["beacon"]:
            print(f"  beacon          {summary['beacon']}")
        for note in notes:
            print(f"  note: {note}")

    return EXIT_ABSENT if summary["kind"] == "no-code" else EXIT_PRESENT


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="selcheck",
        description="Check what a deployed contract actually contains, from a public RPC.",
    )
    parser.add_argument("--version", action="version", version="selcheck 0.1.0")
    subparsers = parser.add_subparsers(dest="command", required=True)

    sel = subparsers.add_parser("sel", help="compute function selectors")
    sel.add_argument("signatures", nargs="+", metavar="SIGNATURE")
    sel.add_argument("--json", action="store_true")
    sel.set_defaults(func=cmd_sel)

    topic = subparsers.add_parser("topic", help="compute event topic hashes")
    topic.add_argument("signatures", nargs="+", metavar="EVENT_SIGNATURE")
    topic.add_argument("--json", action="store_true")
    topic.set_defaults(func=cmd_topic)

    check = subparsers.add_parser("check", help="test whether selectors are present in deployed code")
    check.add_argument("--rpc", required=True, help="JSON-RPC endpoint")
    check.add_argument("--address", required=True, help="contract address")
    check.add_argument("--sig", action="append", required=True, metavar="SIGNATURE", help="repeatable")
    check.add_argument("--timeout", type=int, default=rpc.DEFAULT_TIMEOUT)
    check.add_argument("--json", action="store_true")
    check.set_defaults(func=cmd_check)

    prox = subparsers.add_parser("proxy", help="resolve a proxy to its implementation")
    prox.add_argument("--rpc", required=True, help="JSON-RPC endpoint")
    prox.add_argument("--address", required=True, help="proxy address")
    prox.add_argument("--timeout", type=int, default=rpc.DEFAULT_TIMEOUT)
    prox.add_argument("--json", action="store_true")
    prox.set_defaults(func=cmd_proxy)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exit_error:  # argparse uses 2 for usage errors already
        code = exit_error.code
        return EXIT_USAGE if code is None else int(code)

    try:
        return args.func(args)
    except ValueError as error:
        print(f"error: {error}", file=sys.stderr)
        return EXIT_USAGE


if __name__ == "__main__":
    sys.exit(main())
