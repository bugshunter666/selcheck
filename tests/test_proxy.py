import unittest

from selcheck.proxy import (
    EIP1967_ADMIN_SLOT,
    EIP1967_BEACON_SLOT,
    EIP1967_IMPLEMENTATION_SLOT,
    ZEPPELINOS_IMPLEMENTATION_SLOT,
    describe_proxy,
    eip1167_target,
    word_to_address,
)

IMPLEMENTATION = "0x1234567890abcdef1234567890abcdef12345678"
ADMIN = "0xabcdefabcdefabcdefabcdefabcdefabcdefabcd"
BEACON = "0x9999999999999999999999999999999999999999"


def word(address: str) -> str:
    return "0x" + "0" * 24 + address[2:]


def clone_stub(target: str) -> bytes:
    return bytes.fromhex("363d3d373d3d3d363d73" + target[2:] + "5af43d82803e903d91602b57fd5bf3")


class WordDecoding(unittest.TestCase):
    def test_reads_address_from_low_bytes(self):
        self.assertEqual(word_to_address(word(IMPLEMENTATION)), IMPLEMENTATION)

    def test_zero_slot_is_not_an_address(self):
        self.assertIsNone(word_to_address("0x" + "00" * 32))

    def test_short_word_is_not_an_address(self):
        self.assertIsNone(word_to_address("0x1234"))


class Clones(unittest.TestCase):
    def test_detects_eip1167(self):
        self.assertEqual(eip1167_target(clone_stub(IMPLEMENTATION)), IMPLEMENTATION)

    def test_ignores_other_code(self):
        self.assertIsNone(eip1167_target(bytes.fromhex("6080604052")))

    def test_ignores_stub_with_wrong_suffix(self):
        broken = clone_stub(IMPLEMENTATION)[:-1] + b"\x00"
        self.assertIsNone(eip1167_target(broken))


class Describe(unittest.TestCase):
    def test_no_code(self):
        summary = describe_proxy(b"", {})
        self.assertEqual(summary["kind"], "no-code")
        self.assertIsNone(summary["implementation"])

    def test_plain_contract(self):
        summary = describe_proxy(bytes.fromhex("6080604052"), {})
        self.assertEqual(summary["kind"], "contract")
        self.assertIsNone(summary["implementation"])

    def test_eip1967(self):
        summary = describe_proxy(
            bytes.fromhex("6080604052"),
            {EIP1967_IMPLEMENTATION_SLOT: word(IMPLEMENTATION), EIP1967_ADMIN_SLOT: word(ADMIN)},
        )
        self.assertEqual(summary["kind"], "eip1967-proxy")
        self.assertEqual(summary["implementation"], IMPLEMENTATION)
        self.assertEqual(summary["admin"], ADMIN)

    def test_zeppelinos(self):
        summary = describe_proxy(
            bytes.fromhex("6080604052"), {ZEPPELINOS_IMPLEMENTATION_SLOT: word(IMPLEMENTATION)}
        )
        self.assertEqual(summary["kind"], "zeppelinos-proxy")
        self.assertEqual(summary["implementation"], IMPLEMENTATION)

    def test_beacon_wins_over_implementation(self):
        summary = describe_proxy(
            bytes.fromhex("6080604052"),
            {EIP1967_IMPLEMENTATION_SLOT: word(IMPLEMENTATION), EIP1967_BEACON_SLOT: word(BEACON)},
        )
        self.assertEqual(summary["kind"], "eip1967-beacon-proxy")
        self.assertEqual(summary["beacon"], BEACON)

    def test_clone_short_circuits_storage(self):
        summary = describe_proxy(
            clone_stub(IMPLEMENTATION), {EIP1967_IMPLEMENTATION_SLOT: word(ADMIN)}
        )
        self.assertEqual(summary["kind"], "eip1167-clone")
        self.assertEqual(summary["implementation"], IMPLEMENTATION)


if __name__ == "__main__":
    unittest.main()
