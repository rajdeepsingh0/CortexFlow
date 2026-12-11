import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from cart import total


class CartTest(unittest.TestCase):
    def test_plain(self):
        self.assertEqual(total([10, 20]), 30)

    def test_discount_is_percent(self):
        self.assertEqual(total([100, 100], discount=10), 180)
