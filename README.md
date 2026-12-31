# selcheck

Answer one question from a public RPC: **what is actually deployed at this address, and does it contain the function I care about?**

```
pipx install selcheck
```

## Example

```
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

MIT. Source and issues: https://github.com/bugshunter666/selcheck
