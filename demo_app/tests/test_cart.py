import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from cart import total  # noqa: E402


class CartTest(unittest.TestCase):
    def test_plain_total(self):
        self.assertEqual(total([100, 100]), 200)

    def test_discount_is_percent(self):
        self.assertEqual(total([100, 100], discount=10), 180)


if __name__ == "__main__":
    unittest.main()
