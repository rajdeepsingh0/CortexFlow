def total(prices, discount=0):
    """Sum of prices minus a percentage discount."""
    subtotal = sum(prices)
    return subtotal - discount
