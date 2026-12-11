"""Prints a small table. Needs the 'tabulate' package (listed in requirements.txt)."""
from tabulate import tabulate

print(tabulate([["apple", 3], ["pear", 5]], headers=["item", "qty"]))
