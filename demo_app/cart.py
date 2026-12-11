"""Tiny shopping-cart module used by the demo pipeline."""


def total(prices, discount=0):
    """Total price. `discount` is a PERCENT (10 means 10% off)."""
    subtotal = sum(prices)
    return subtotal - discount  # BUG on purpose: subtracts the percent as if it were money
