import unittest

from selcheck.selectors import find_selector, is_address, is_selector, normalize_signature, selector


class Normalise(unittest.TestCase):
    def test_plain(self):
        self.assertEqual(normalize_signature("transfer(address,uint256)"), "transfer(address,uint256)")

    def test_strips_spaces_after_commas(self):
        # A space inside the signature hashes to a different selector, silently.
        self.assertEqual(normalize_signature("transfer(address, uint256)"), "transfer(address,uint256)")

    def test_strips_function_keyword_and_visibility(self):
        self.assertEqual(
            normalize_signature("function storeFragmentMeta(bytes32,bytes,address,bytes) external onlyOwner"),
            "storeFragmentMeta(bytes32,bytes,address,bytes)",
        )

    def test_strips_returns_clause(self):
        self.assertEqual(
            normalize_signature("balanceOf(address) returns (uint256)"), "balanceOf(address)"
        )

    def test_rejects_non_signature(self):
        with self.assertRaises(ValueError):
            normalize_signature("transfer")


class Selectors(unittest.TestCase):
    def test_known_erc20_selectors(self):
        self.assertEqual(selector("transfer(address,uint256)"), "0xa9059cbb")
        self.assertEqual(selector("balanceOf(address)"), "0x70a08231")
        self.assertEqual(selector("approve(address,uint256)"), "0x095ea7b3")

    def test_no_argument(self):
        self.assertEqual(selector("totalSupply()"), "0x18160ddd")

    def test_is_selector(self):
        self.assertTrue(is_selector("0xa9059cbb"))
        self.assertFalse(is_selector("0xa9059cb"))

    def test_is_address(self):
        self.assertTrue(is_address("0x" + "ab" * 20))
        self.assertFalse(is_address("0x1234"))


class FindInCode(unittest.TestCase):
    def test_finds_push4_immediate(self):
        code = bytes.fromhex("608060405263a9059cbb14")
        self.assertEqual(find_selector(code, "0xa9059cbb"), [6])

    def test_reports_every_offset(self):
        code = bytes.fromhex("63a9059cbb00" + "63a9059cbb")
        self.assertEqual(find_selector(code, "0xa9059cbb"), [1, 7])

    def test_absent(self):
        self.assertEqual(find_selector(bytes.fromhex("6080604052"), "0xa9059cbb"), [])

    def test_rejects_short_selector(self):
        with self.assertRaises(ValueError):
            find_selector(b"\x00", "0xa9")


if __name__ == "__main__":
    unittest.main()
