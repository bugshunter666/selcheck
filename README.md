# selcheck

[![ci](https://github.com/bugshunter666/selcheck/actions/workflows/ci.yml/badge.svg)](https://github.com/bugshunter666/selcheck/actions/workflows/ci.yml)

Answer one question from a public RPC: **what is actually deployed at this address, and does it contain the function I care about?**

Every security report starts with this question, and the answer is usually taken on trust from a block explorer tab someone had open. `selcheck` answers it from the chain: it computes the selector you mean, looks for it in the runtime bytecode, resolves proxies to their implementation, and exits with a status a script can branch on.

It has no dependencies. The keccak-256 it needs is in the package, in Python, because a security tool that fails to install is a security tool nobody runs.

## Install

```
pipx install git+https://github.com/bugshunter666/selcheck
```

There is no PyPI package; install it from the repository, as above. From a checkout, `pip install .` works the same way.

## Use

Function selectors and event topics, computed locally, no network:

```console
$ selcheck sel 'transfer(address,uint256)' 'balanceOf(address)'
0xa9059cbb  transfer(address,uint256)
0x70a08231  balanceOf(address)

$ selcheck topic 'Transfer(address,address,uint256)'
0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef
```

Is the function in the deployed code. Start with the address people quote, which is often a proxy, and the answer can surprise you:

```console
$ selcheck check --rpc https://ethereum-rpc.publicnode.com \
    --address 0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48 \
    --sig 'transfer(address,uint256)'
chain 1  0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48  2186 bytes of runtime code
  absent   0xa9059cbb  transfer(address,uint256)
```

So resolve it, and check the code that actually runs:

```console
$ selcheck proxy --rpc https://ethereum-rpc.publicnode.com --address 0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48
chain 1  0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48  2186 bytes of runtime code
  kind            zeppelinos-proxy
  implementation  0x43506849d7c04f9138d1a2050bbf3a0c054402dd

$ selcheck check --rpc https://ethereum-rpc.publicnode.com \
    --address 0x43506849d7c04f9138d1a2050bbf3a0c054402dd \
    --sig 'transfer(address,uint256)'
chain 1  0x43506849d7c04f9138d1a2050bbf3a0c054402dd  23464 bytes of runtime code
  present  0xa9059cbb  transfer(address,uint256)  (matches at bytes 356, 18962)
```

Two matches: one is the dispatcher, one is something else. That is the offsets earning their keep. Without them you would not know there was anything to look at.

The same two commands on an EIP-1967 proxy:

```console
$ selcheck proxy --rpc https://ethereum-rpc.publicnode.com --address 0x2e7dF4fAf35a1599979C7E764444e112d936ec42
chain 1  0x2e7df4faf35a1599979c7e764444e112d936ec42  1814 bytes of runtime code
  kind            eip1967-proxy
  implementation  0x5d6d9d01a79625d5175d68a4b7eb1ff390438245
  admin           0x4ecbfabf336a757fe82898e0e1083a6cbb042c3d

$ selcheck check --rpc https://ethereum-rpc.publicnode.com \
    --address 0x5d6d9d01a79625d5175d68a4b7eb1ff390438245 \
    --sig 'approveToken(address)' \
    --sig 'storeFragmentMeta(bytes32,bytes,address,bytes)'
chain 1  0x5d6d9d01a79625d5175d68a4b7eb1ff390438245  3728 bytes of runtime code
  present  0x80b2edd8  approveToken(address)  (matches at bytes 76)
  absent   0x3f9ec78e  storeFragmentMeta(bytes32,bytes,address,bytes)
```

`--json` on `check` and `proxy` gives the same information for scripting:

```console
$ selcheck check --json --rpc "$RPC" --address "$ADDRESS" --sig 'transfer(address,uint256)' | jq '.results[0].offsets'
[356, 18962]
```

## What a match means, and what it does not

A selector match is a **strong signal, not a proof**. `selcheck` looks for the four bytes Solidity's dispatcher compares against, which is what `PUSH4 <selector>` puts in the runtime code. Those four bytes can also appear:

- as a constant used for something else, such as a permit or a typehash comparison,
- inside another function's body, or in data the contract returns,
- in a dead code path the dispatcher never reaches.

That is why every match prints its byte offsets. A single match at an offset that sits in the dispatcher's comparison chain is strong evidence; two matches, as in the example above, mean at least one of them is something else. A missing selector is the stronger answer of the two: if the four bytes are not in the code at all, the function is not there.

For the same reason `selcheck` never claims a contract is safe, verified, or the right contract. It reports bytes.

## What the proxy command cannot resolve

`selcheck proxy` reads the standard slots and stubs:

- EIP-1967 implementation, admin and beacon slots,
- the pre-1967 ZeppelinOS implementation slot (which is how USDC above resolves),
- EIP-1167 minimal proxy clones, by their 45-byte stub.

It prints a note instead of guessing when the address is none of those:

- **Custom proxies.** Code that contains `DELEGATECALL` but sets no known slot gets a note saying the tool cannot resolve it. Some proxies keep the implementation in a bespoke slot, or behind a beacon it does not know.
- **Diamonds (EIP-2535).** If `diamondCut` is present, the implementation is per selector and lives in the diamond's facet mapping, which `selcheck` does not read.
- **Beacons.** A beacon proxy's implementation is behind `implementation()` on the beacon. `selcheck` prints the beacon address and stops there rather than following it.

An address with no code exits 1 and says so, which is what you want when checking whether a counterfactual clone was ever deployed.

## Exit codes

The exit code is part of the interface:

| Code | Meaning |
| --- | --- |
| 0 | selector present, or the command succeeded |
| 1 | selector absent, or no code at the address |
| 2 | usage error, or the RPC call failed |

```console
$ selcheck check --rpc "$RPC" --address "$ADDRESS" --sig 'storeFragmentMeta(bytes32,bytes,address,bytes)' > /dev/null
$ echo $?
1
```

## Why it exists

I check deployments: whether the fix a team announced is in the code, whether the address in a report is the proxy or the implementation, whether the function a doc describes exists at all. Done by hand, that is a shell loop around a JSON-RPC call, and the one time it matters is the one time the loop has a bug.

Both commands above are the two checks I kept doing by hand. The difference they close is between reading the code that was described and the code that is actually deployed.

## Tests

```console
python -m unittest discover -s tests -t .
```

The suite needs no network. The keccak implementation is checked two ways: against published digests, and by building SHA3-256 on the same permutation and comparing with `hashlib.sha3_256` across block boundaries, which is what catches a padding mistake at the block edge. The command tests run against a fake JSON-RPC server on localhost, with fixtures for code containing a selector, code without it, empty code, an EIP-1967 slot, a clone stub, and a failing node.

CI runs the suite on Python 3.9 through 3.12 and builds the wheel.

## License

MIT. See [LICENSE](LICENSE).
