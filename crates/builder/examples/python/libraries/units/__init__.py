"""A small library. Its files are in the package of the application."""

from .temperature import to_fahrenheit


def describe(celsius):
    return "%d C = %d F" % (celsius, to_fahrenheit(celsius))
