"""Convert the temperatures in the arguments from Celsius to Fahrenheit."""

import sys

from units import describe

for argument in sys.argv[1:] or ["0", "20", "37", "100"]:
    print(describe(int(argument)))
